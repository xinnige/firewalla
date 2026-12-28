/*    Copyright 2026 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or  modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
'use strict';

// Links the action history rows one user action sent (firecommit#3550). A row that joins a group gets
// action.group.anchor, the ts of the row the group is named after; an anchor that rows may come before
// lists them in action.group.followers. Readers join every row linked either way into one group.
// The links are made when a row is saved, from the rows of the same phone before it: rules in
// action_group_rules.json (replaced as a whole by config actionGroupRules), the rows between the
// App's activity:begin and activity:end, and the op the App tags each request with (action.op, {id, name}):
// rows with the same named op are one group, named by the op, and never go through the rules. The App tags
// every other write with an unnamed op, an id without a name: those rows go through the rules like untagged
// ones, and the rules never join them with a row of a named op.

const _ = require('lodash');
const log = require('../net2/logger.js')(__filename);
const fc = require('../net2/config.js');
const shipped = require('./action_group_rules.json');

const VERSION = 1;
const MAX_ROWS = 500; // per phone, a bulk change is not worth more
const MAX_OPS = 64; // open ops, and ended activities waiting for a late end, per phone
const STALE = Symbol('stale'); // a replayed row no new row may link to

// values at a path from the row: `[]` takes every element, `*` every value, `<path>:after(<prefix>)` the
// rest of each string value that starts with prefix
function values(row, path) {
  const after = /^(.*):after\((.*)\)$/.exec(path);
  if (after) return values(row, after[1]).filter(v => _.isString(v) && v.startsWith(after[2])).map(v => v.substring(after[2].length));
  let current = [row];
  for (const seg of path.split('.')) {
    const each = seg.endsWith('[]');
    const key = each ? seg.slice(0, -2) : seg;
    let next = [];
    for (const c of current) {
      if (!_.isObject(c)) continue;
      if (key === '*') next.push(...Object.values(c));
      else if (_.has(c, key)) next.push(c[key]);
    }
    if (each) next = _.flatten(next.filter(Array.isArray));
    current = next;
  }
  return current.filter(v => !_.isNil(v));
}

function checkPath(path) {
  if (!_.isString(path) || !path || (path.includes('(') && !/^[^()]+:after\([^()]*\)$/.test(path)))
    throw new Error(`unsupported path ${path}`);
}

// link values are compared as strings, a device's tags are numbers and objectId.uid a string
const same = (a, b) => !_.isObject(a) && !_.isObject(b) && String(a) === String(b);

const VALUE_OPS = {
  eq: (vs, arg) => vs.some(v => _.isObject(arg) ? _.isEqual(v, arg) : same(v, arg)),
  ne: (vs, arg) => !vs.some(v => _.isObject(arg) ? _.isEqual(v, arg) : same(v, arg)),
  in: (vs, arg) => _.isArray(arg) && vs.some(v => arg.some(a => same(v, a))),
  prefix: (vs, arg) => vs.some(v => _.isString(v) && v.startsWith(arg)),
  exists: (vs, arg) => (vs.length > 0) === Boolean(arg),
  contains: (vs, arg) => vs.some(v => _.isString(v) ? v.includes(arg) : _.isArray(v) && v.some(e => same(e, arg))),
};

// a matcher as a function of a row; an unknown field or operator throws, so the rule is skipped
function matcher(spec) {
  if (!_.isPlainObject(spec)) throw new Error('matcher is not an object');
  const tests = [];
  for (const [field, arg] of Object.entries(spec)) {
    if (field === 'action') {
      for (const key of Object.keys(arg)) if (!['mtype', 'item'].includes(key)) throw new Error(`unsupported action.${key}`);
      const items = _.castArray(arg.item || []);
      // a row saved before the box recorded action.mtype is matched on its item alone
      tests.push(row => (!arg.mtype || !row.action.mtype || row.action.mtype === arg.mtype) && (!items.length || items.includes(row.action.item)));
    } else if (field === 'target') {
      for (const key of Object.keys(arg)) if (!['eq', 'prefix'].includes(key)) throw new Error(`unsupported target.${key}`);
      tests.push(row => (_.isNil(arg.eq) || row.target === arg.eq) && (_.isNil(arg.prefix) || (_.isString(row.target) && row.target.startsWith(arg.prefix))));
    } else if (field === 'value') {
      for (const [path, cond] of Object.entries(arg)) {
        checkPath(path);
        for (const [op, opArg] of Object.entries(cond)) {
          if (!_.has(VALUE_OPS, op)) throw new Error(`unsupported operator ${op}`);
          tests.push(row => VALUE_OPS[op](values(row, path), opArg));
        }
      }
    } else if (field === 'diffHas') {
      const keys = _.castArray(arg);
      // a policy set's diff lists its changed keys, a network save's has its changed sections
      tests.push(row => { const diff = row.diff; const has = _.isArray(diff) ? diff : _.isPlainObject(diff) ? Object.keys(diff) : []; return keys.some(k => has.includes(k)) });
    } else throw new Error(`unsupported matcher ${field}`);
  }
  return row => tests.every(t => t(row));
}

function compileRule(r) {
  if (!_.isPlainObject(r) || !r.id || !_.isArray(r.followers) || !r.followers.length) throw new Error('incomplete rule');
  if (!(Number(r.windowSec) > 0)) throw new Error('no windowSec');
  const link = _.castArray(r.link || []);
  for (const l of link) { checkPath(l.anchor); checkPath(l.follower) }
  // without any tie a rule would join every row in its window
  if (!link.length && !r.sameId && !r.adjacent) throw new Error('no link, sameId or adjacent');
  return { id: String(r.id), anchor: matcher(r.anchor), followers: r.followers.map(matcher), link,
    sameId: Boolean(r.sameId), adjacent: Boolean(r.adjacent), before: Boolean(r.before), windowSec: Number(r.windowSec) };
}

class ActionGrouper {
  constructor() {
    this.phones = new Map();
    this.compiledFrom = null;
    this.conf = null;
  }

  // the rules in use: config actionGroupRules when it is a version this box knows, the shipped file otherwise
  config() {
    const custom = fc.getConfig().actionGroupRules;
    const source = _.isPlainObject(custom) && custom.version === VERSION && _.isArray(custom.rules) ? custom : shipped;
    if (source === this.compiledFrom) return this.conf;
    // groups and activities opened under other rules or windows are dropped: a missed join, never a wrong one
    if (this.conf) this.phones = new Map();
    const rules = [];
    for (const r of source.rules) {
      try { rules.push(compileRule(r)) } catch (err) { log.warn('Skip action group rule', r && r.id, err.message) }
    }
    const automatic = [];
    for (const m of _.castArray(source.automatic || [])) {
      try { automatic.push(matcher(m)) } catch (err) { log.warn('Skip automatic action matcher', err.message) }
    }
    const activity = Object.assign({}, shipped.activity, source.activity);
    const op = { enabled: _.get(source, 'op.enabled', _.get(shipped, 'op.enabled', true)) !== false };
    this.compiledFrom = source;
    this.conf = { rules, automatic, activity, op, keepSec: _.max(rules.map(r => r.windowSec)) || 0 };
    log.info(`Action group rules: ${rules.length} of ${source.rules.length}, ${source === shipped ? 'shipped' : 'from config'}`);
    return this.conf;
  }

  // how far back load() has to read to rebuild the open groups and activities after a restart
  lookbackSec() {
    const conf = this.config();
    // the windows maxSec() hands out, so a zero or non-number in the table never shortens the replay
    const table = conf.activity.maxSec;
    const kinds = _.isPlainObject(table) ? Object.keys(table) : [];
    return Math.max(conf.keepSec, this.maxSec('default'), ...kinds.map(k => this.maxSec(k)));
  }

  // replays saved rows, oldest first, without changing them. A row whose saved group differs from the one
  // replay gives it (a rule saved it while op grouping was off, or the read cut its begin or its op's first
  // row) has links that lead to rows replay does not know: no rule takes it and no op stays open on it, so no
  // new row links to it
  load(rows) {
    for (const row of rows) {
      const copy = _.cloneDeep(row);
      const saved = _.isPlainObject(_.get(copy, 'action.group')) ? copy.action.group : null;
      if (_.isPlainObject(copy.action)) { delete copy.action.group; delete copy.action.automatic }
      try {
        this.group(copy);
        if (_.isEqual(_.get(copy, 'action.group', null), saved)) continue;
        copy[STALE] = true;
        const op = _.isPlainObject(copy.action) && this.op(copy);
        const eid = _.get(copy, 'appInfo.eid');
        const phone = eid && this.phones.get(eid);
        const g = phone && op && phone.ops.get(op.id);
        if (g && g.ts === Number(copy.ts)) phone.ops.delete(op.id);
      } catch (err) { }
    }
  }

  // a burst of ops, or of activities, from one phone keeps only the newest
  static remember(map, key, value) {
    map.delete(key);
    while (map.size >= MAX_OPS) map.delete(map.keys().next().value);
    map.set(key, value);
  }

  phone(eid) {
    if (!this.phones.has(eid)) this.phones.set(eid, { rows: [], activity: null, closed: new Map(), ops: new Map() });
    return this.phones.get(eid);
  }

  closeActivity(phone) {
    if (!phone.activity) return;
    // an end sent late, after the App restarts, still finds it
    ActionGrouper.remember(phone.closed, phone.activity.activityId, phone.activity);
    phone.activity = null;
  }

  // kind comes from the App: only the table's own positive numbers count, never an inherited key like __proto__
  static seconds(table, key) {
    if (!_.isPlainObject(table) || !Object.prototype.hasOwnProperty.call(table, key)) return undefined;
    const v = table[key];
    return Number.isFinite(v) && v > 0 ? v : undefined;
  }

  maxSec(kind) {
    const activity = this.config().activity;
    return ActionGrouper.seconds(activity.maxSec, kind) || ActionGrouper.seconds(activity.maxSec, 'default') || 1200;
  }

  idleSec(kind) {
    const activity = this.config().activity;
    return ActionGrouper.seconds(activity.idleSecByKind, kind) || activity.idleSec;
  }

  // the op the App tagged the row with, when grouping by op is on and its id is usable
  op(row) {
    if (!this.config().op.enabled) return null;
    const op = row.action.op;
    return _.isPlainObject(op) && _.isString(op.id) && op.id ? op : null;
  }

  // sets row.action.group (and action.automatic) from the rows of the same phone before it; rows come in ts order
  group(row) {
    const eid = _.get(row, 'appInfo.eid');
    if (!eid || !_.isPlainObject(row.action) || row.action.autoTriggered) return;
    const conf = this.config();
    const ts = Number(row.ts);
    const phone = this.phone(eid);
    const item = row.action.item;

    const forget = ts - Math.max(conf.keepSec, 0);
    while (phone.rows.length && (phone.rows[0].ts < forget || phone.rows.length >= MAX_ROWS)) phone.rows.shift();
    // an end the App sends on its next launch, after the box closed the activity
    for (const [id, a] of phone.closed) if (a.deadline + 3600 < ts) phone.closed.delete(id);
    const act = phone.activity;
    if (act && (ts > act.deadline || ts - act.lastTs > this.idleSec(act.kind))) this.closeActivity(phone);
    for (const [id, o] of phone.ops) if (ts > o.deadline) phone.ops.delete(id);

    // the App sends these without a tap, they never join a user's group
    if (conf.automatic.some(m => m(row))) {
      row.action.automatic = true;
      return;
    }

    const op = this.op(row);
    // op: the row belongs to a named op, so no rule links it
    const entry = { row, ts, id: row.id, root: ts, op: Boolean(op && op.name) };
    const value = _.isPlainObject(row.action.value) ? row.action.value : {};
    if (item === 'activity:begin') {
      this.closeActivity(phone);
      if (row.success !== false && !_.isNil(value.activityId)) {
        const kind = String(value.kind || '');
        phone.activity = { ts, activityId: String(value.activityId), kind, deadline: ts + this.maxSec(kind), lastTs: ts };
        // the flow's own op: its rows join the begin row even after the activity closes
        if (op && op.name) ActionGrouper.remember(phone.ops, op.id, { ts, name: op.name, deadline: ts + this.maxSec(kind) });
      }
      phone.rows.push(entry);
      return;
    }
    if (item === 'activity:end') {
      const id = String(value.activityId);
      const a = phone.activity && phone.activity.activityId === id ? phone.activity : phone.closed.get(id);
      // an end without its begin is ignored, it is no part of another flow
      if (!a) return;
      row.action.group = { anchor: a.ts, rule: `activity:${a.kind}` };
      entry.root = a.ts;
      if (a === phone.activity) phone.activity = null;
      phone.closed.delete(id);
      // only the activity's own op closes with it
      if (op && phone.ops.has(op.id) && phone.ops.get(op.id).ts === a.ts) phone.ops.delete(op.id);
      phone.rows.push(entry);
      return;
    }
    // a row the App says belongs to another action stays out of the activity
    const own = op && phone.ops.get(op.id);
    const otherOp = op && op.name && phone.activity && !(own && own.ts === phone.activity.ts && own.name === op.name);
    if (phone.activity && !otherOp) {
      row.action.group = { anchor: phone.activity.ts, rule: `activity:${phone.activity.kind}` };
      phone.activity.lastTs = ts;
      entry.root = phone.activity.ts;
      phone.rows.push(entry);
      return;
    }

    if (op && op.name) {
      let g = phone.ops.get(op.id);
      // one id sent under two names is no single action: the row stands alone
      if (g && g.name !== op.name) {
        phone.rows.push(entry);
        return;
      }
      if (!g) {
        const kind = op.name.startsWith('activity:') ? op.name.substring('activity:'.length) : 'default';
        g = { ts, name: op.name, deadline: ts + this.maxSec(kind) };
        ActionGrouper.remember(phone.ops, op.id, g);
      }
      // the first row anchors to itself, so a group of one row is named too
      row.action.group = { anchor: g.ts, rule: g.name };
      entry.root = g.ts;
      phone.rows.push(entry);
      return;
    }

    const rows = phone.rows;
    const prev = _.last(rows);
    const linked = (rule, anchorRow, followerRow) => rule.link.some(l => {
      const anchorValues = values(anchorRow, l.anchor);
      return values(followerRow, l.follower).some(v => anchorValues.some(a => same(a, v)));
    });
    // a rule links rows before this one, after a clock stepped back a cached row can be later; a row of an
    // activity or a marker stays with its activity
    const usable = (r) => r.ts <= ts && !r.op && !r.row[STALE] && !_.startsWith(r.row.action.item, 'activity:') && !_.startsWith(_.get(r.row, 'action.group.rule'), 'activity:');

    // the first rule in file order that links this row, as a follower of an anchor before it, or as an
    // anchor that rows came before
    for (const rule of conf.rules) {
      let anchor = null;
      if (rule.followers.some(m => m(row))) {
        // the newest anchor in the window
        for (let i = rows.length - 1; i >= 0; i--) {
          const a = rows[i];
          if (ts - a.ts > rule.windowSec) break;
          if (!usable(a) || !rule.anchor(a.row)) continue;
          if (rule.sameId && a.id !== row.id) continue;
          // the next row from the phone after the group's last one
          if (rule.adjacent && !(prev && prev.root === a.root)) continue;
          if (rule.link.length && !linked(rule, a.row, row)) continue;
          anchor = a;
          break;
        }
      }
      const followers = [];
      if (rule.before && rule.anchor(row)) {
        for (let i = rows.length - 1; i >= 0; i--) {
          const f = rows[i];
          if (ts - f.ts > rule.windowSec) break;
          const ok = usable(f) && rule.followers.some(m => m(f.row)) && (!rule.sameId || f.id === row.id) &&
            (!rule.link.length || linked(rule, row, f.row));
          // adjacent: only the run of rows right before this one
          if (!ok) { if (rule.adjacent) break; continue; }
          followers.push(f);
        }
      }
      if (!anchor && !followers.length) continue;
      if (anchor) {
        row.action.group = { anchor: anchor.ts, rule: rule.id };
        entry.root = anchor.root;
      }
      if (followers.length) {
        row.action.group = Object.assign({}, row.action.group, { followers: _.sortBy(followers.map(f => ({ ts: f.ts, rule: rule.id })), 'ts') });
        // one group in memory too, as readers join them: a later adjacent row sees it
        const roots = followers.map(f => f.root);
        for (const r of rows) if (roots.includes(r.root)) r.root = entry.root;
      }
      break;
    }
    rows.push(entry);
  }
}

module.exports = ActionGrouper;
module.exports.values = values;
module.exports.compileRule = compileRule;
