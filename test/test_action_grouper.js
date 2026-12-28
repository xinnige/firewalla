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

const chai = require('chai');
const expect = chai.expect;
const fc = require('../net2/config.js');
const ActionGrouper = require('../lib/ActionGrouper.js');
const shipped = require('../lib/action_group_rules.json');

const row = (ts, item, value, more = {}) => Object.assign({ ts, id: `id-${ts}`, target: '0.0.0.0', appInfo: { eid: 'phone-a' },
  action: Object.assign({ mtype: 'cmd', item, value }, more.action) }, _.omit(more, 'action'));
const _ = require('lodash');

describe('ActionGrouper', () => {
  let getConfig;
  let rules;
  const withRules = (list, extra = {}) => { rules = Object.assign({ version: 1, rules: list }, extra) };
  before(() => {
    getConfig = fc.getConfig;
    fc.getConfig = () => Object.assign({}, getConfig(), rules ? { actionGroupRules: rules } : {});
  });
  after(() => { fc.getConfig = getConfig });
  beforeEach(() => { rules = null });

  it('compiles every shipped rule', () => {
    const g = new ActionGrouper();
    expect(g.config().rules.length).to.equal(shipped.rules.length);
  });

  it('joins a device set carrying the new group uid to the group created before it', () => {
    const g = new ActionGrouper();
    const create = row(100, 'tag:create', { name: 'Kids', obj: { type: 'group' } }, { action: { objectId: { uid: '5' } } });
    const add = row(103, 'policy', { tags: [5] }, { target: 'AA:BB:CC:DD:EE:01', action: { mtype: 'set' }, diff: ['tags'] });
    const other = row(104, 'policy', { tags: [6] }, { target: 'AA:BB:CC:DD:EE:02', action: { mtype: 'set' } });
    const otherPhone = row(105, 'policy', { tags: [5] }, { target: 'AA:BB:CC:DD:EE:03', action: { mtype: 'set' }, appInfo: { eid: 'phone-b' } });
    [create, add, other, otherPhone].forEach(r => g.group(r));
    expect(create.action).to.not.have.property('group');
    expect(add.action.group).to.eql({ anchor: 100, rule: 'create-group-with-devices' });
    expect(other.action).to.not.have.property('group'); // no common value
    expect(otherPhone.action).to.not.have.property('group'); // another phone
  });

  describe('custom rules', () => {
    const linkRule = { id: 'link', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], link: [{ anchor: 'action.value.k', follower: 'target:after(x:)' }], windowSec: 10 };

    it('replaces the shipped rules with config actionGroupRules, and skips a rule it cannot read', () => {
      withRules([linkRule, { id: 'bad', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' }, value: { 'action.value.k': { near: 1 } } }], sameId: true, windowSec: 10 },
        { id: 'loose', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], windowSec: 10 }]);
      expect(new ActionGrouper().config().rules.map(r => r.id)).to.eql(['link']);
      // a version it does not know falls back to the shipped file
      rules = { version: 2, rules: [linkRule] };
      expect(new ActionGrouper().config().rules.length).to.equal(shipped.rules.length);
    });

    it('links on a common value within the window only', () => {
      withRules([linkRule]);
      const g = new ActionGrouper();
      const a = row(100, 'a', { k: 7 });
      const f1 = row(105, 'f', {}, { target: 'x:7' });
      const f2 = row(111, 'f', {}, { target: 'x:7' });
      [a, f1, f2].forEach(r => g.group(r));
      expect(f1.action.group).to.eql({ anchor: 100, rule: 'link' });
      expect(f2.action).to.not.have.property('group'); // 11 s after the anchor
    });

    it('joins an adjacent follower only right after the group', () => {
      withRules([{ id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'f'), row(102, 'f'), row(103, 'x'), row(104, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'adj' });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' });
      expect(rows[4].action).to.not.have.property('group'); // another row came in between
    });

    it('lists the rows a before rule lets come first on the anchor', () => {
      withRules([{ id: 'pre', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], sameId: true, before: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const f = row(100, 'f'); const a = row(101, 'a'); a.id = f.id;
      [f, a].forEach(r => g.group(r));
      expect(a.action.group).to.eql({ followers: [{ ts: 100, rule: 'pre' }] });
    });

    it('takes the first rule in file order, as a follower or as an anchor', () => {
      withRules([{ id: 'first', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 },
        { id: 'second', anchor: { action: { item: 'f' } }, followers: [{ action: { item: 'a' } }], sameId: true, before: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'x'), row(102, 'a'), row(103, 'f')];
      rows[3].id = rows[0].id;
      rows.forEach(r => g.group(r));
      expect(rows[3].action.group).to.eql({ anchor: 102, rule: 'first' }); // not also the before link to 100
    });

    it('treats rows a before rule linked as one group for a later adjacent row', () => {
      withRules([{ id: 'pre', anchor: { action: { item: 'b' } }, followers: [{ action: { item: 'a' } }], adjacent: true, before: true, windowSec: 60 },
        { id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'b'), row(102, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ followers: [{ ts: 100, rule: 'pre' }] });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' }); // b, right before, is in a's group
    });

    it('never links to a row with a later ts', () => {
      withRules([linkRule]);
      const g = new ActionGrouper();
      const a = row(200, 'a', { k: 7 });
      const f = row(150, 'f', {}, { target: 'x:7' }); // the clock stepped back
      [a, f].forEach(r => g.group(r));
      expect(f.action).to.not.have.property('group');
    });

    it('skips a rule with an operator the engine does not define', () => {
      withRules([{ id: 'proto', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' }, value: { 'action.value.k': { toString: 1 } } }], sameId: true, windowSec: 10 }]);
      expect(new ActionGrouper().config().rules).to.eql([]);
    });

    it('marks automatic rows and keeps them out of groups', () => {
      withRules([{ id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }],
        { automatic: [{ action: { item: 'auto' } }] });
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'auto'), row(102, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.automatic).to.equal(true);
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' }); // an automatic row does not break adjacency
    });
  });

  describe('activities', () => {
    beforeEach(() => withRules([], { activity: { idleSec: 60, maxSec: { default: 600 } } }));

    it('reads back at least as far as the windows the grouper uses, whatever the table holds', () => {
      withRules([], { activity: { idleSec: 60, maxSec: { default: 0, apAdopt: 'abc', import: 1800 } } });
      expect(new ActionGrouper().lookbackSec()).to.equal(1800);
      withRules([], { activity: { idleSec: 60, maxSec: { default: 0 } } });
      expect(new ActionGrouper().lookbackSec()).to.equal(1200); // what maxSec() falls back to
      withRules([], { activity: { idleSec: 60, maxSec: 'x' } });
      expect(new ActionGrouper().lookbackSec()).to.equal(1200);
    });

    it('folds the rows between begin and end under begin', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x1', kind: 'import' }), row(110, 'policy:create', {}),
        row(120, 'activity:end', { activityId: 'x1', result: 'ok' }), row(130, 'policy:create', {})];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
      expect(rows[3].action).to.not.have.property('group');
    });

    it('closes an activity left open after idleSec, a late end still finds it', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x2', kind: 'import' }), row(200, 'policy:create', {}),
        row(300, 'activity:end', { activityId: 'x2', result: 'interrupted' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
    });

    it('ends one at the next begin, ignores an end without begin', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x3', kind: 'a' }), row(101, 'activity:begin', { activityId: 'x4', kind: 'b' }),
        row(102, 'policy:create', {}), row(103, 'activity:end', { activityId: 'nope' }), row(104, 'policy:create', {})];
      rows.forEach(r => g.group(r));
      expect(rows[2].action.group).to.eql({ anchor: 101, rule: 'activity:b' });
      expect(rows[3].action).to.not.have.property('group'); // no part of x4
      expect(rows[4].action.group).to.eql({ anchor: 101, rule: 'activity:b' });
    });

    it('does not let a later tap join a row of an ended activity', () => {
      rules = Object.assign({}, rules, { rules: [{ id: 'link', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], link: [{ anchor: 'action.value.k', follower: 'action.value.k' }], windowSec: 60 }] });
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x6', kind: 'import' }), row(101, 'a', { k: 1 }),
        row(102, 'activity:end', { activityId: 'x6' }), row(103, 'f', { k: 1 })];
      rows.forEach(r => g.group(r));
      expect(rows[3].action).to.not.have.property('group');
    });

    it('rebuilds an open activity from saved rows', () => {
      const g = new ActionGrouper();
      g.load([row(100, 'activity:begin', { activityId: 'x5', kind: 'import' })]);
      const r = row(110, 'policy:create', {});
      g.group(r);
      expect(r.action.group).to.eql({ anchor: 100, rule: 'activity:import' });
    });
  });

  it('joins a device set to a new user\'s affiliated group', () => {
    const g = new ActionGrouper();
    const create = row(100, 'tag:create', { name: 'Ann', obj: { type: 'user' }, affiliated: { name: 'Ann devices' } }, { action: { objectId: { uid: '8', affiliatedUid: '9' } } });
    const add = row(103, 'policy', { tags: [9] }, { target: 'AA:BB:CC:DD:EE:01', action: { mtype: 'set' }, diff: ['tags'] });
    [create, add].forEach(r => g.group(r));
    expect(add.action.group).to.eql({ anchor: 100, rule: 'create-user-with-devices' });
  });

  it('marks a scheduled sampleOnce automatic and groups manual latency target checks', () => {
    const g = new ActionGrouper();
    const auto = row(100, 'sampleOnce', {});
    const checks = [row(110, 'sampleOnce', { save_result: false, target: '1.1.1.1' }), row(111, 'sampleOnce', { save_result: false, target: '8.8.8.8' })];
    checks.forEach(c => { c.id = 'tap-1' });
    [auto, ...checks].forEach(r => g.group(r));
    expect(auto.action.automatic).to.equal(true);
    expect(checks[0].action).to.not.have.property('automatic');
    expect(checks[1].action.group).to.include({ anchor: 110, rule: 'network-monitor-target-check' });
  });

  it('anchors a box policy set on what its diff changed', () => {
    const g = new ActionGrouper();
    const set = row(100, 'policy', { tags: ['9'] }, { target: 'AA:BB:CC:DD:EE:02', action: { mtype: 'set' }, diff: [] });
    expect(g.config().rules.find(r => r.id === 'device-group-membership-batch')).to.exist;
    g.group(set);
    expect(set.action).to.not.have.property('group');
  });

  describe('op from the App', () => {
    const LINK = [{ id: 'pf', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }],
      link: [{ anchor: 'action.value.k', follower: 'action.value.k' }], windowSec: 60 }];
    const opRow = (ts, item, op, value = {}) => row(ts, item, value, { action: { op } });
    beforeEach(() => withRules(LINK, { activity: { idleSec: 60, maxSec: { default: 600, apAdopt: 2400 }, idleSecByKind: { apAdopt: 2400 } } }));

    it('same op joins with the first row self-anchored', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'policy:create', { id: 'o1', name: 'qos-rule-edit' }), opRow(101, 'policy:update', { id: 'o1', name: 'qos-rule-edit' })];
      rows.forEach(r => g.group(r));
      expect(rows[0].action.group).to.eql({ anchor: 100, rule: 'qos-rule-edit' });
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'qos-rule-edit' });
    });

    it('a single-row op is named', () => {
      const g = new ActionGrouper();
      const r = opRow(100, 'policy:create', { id: 'o2', name: 'dmz-save' });
      g.group(r);
      expect(r.action.group).to.eql({ anchor: 100, rule: 'dmz-save' });
    });

    // the App tags every write it has no name for with an unnamed op, so those rows group as if untagged
    it('unnamed op rows go through the rules, with rows without an op and with each other', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'a', { k: 1 }), opRow(101, 'f', { id: 'o3' }, { k: 1 }),
        opRow(200, 'a', { id: 'u1' }, { k: 2 }), opRow(201, 'f', { id: 'u2' }, { k: 2 })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'pf' });
      expect(rows[3].action.group).to.eql({ anchor: 200, rule: 'pf' });
    });

    it('an unnamed op row as an anchor collects rule followers that came before it', () => {
      withRules([{ id: 'pre', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], sameId: true, before: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [opRow(100, 'f', { id: 'u3' }), opRow(101, 'a', { id: 'u4' })];
      rows.forEach(r => { r.id = 'same'; g.group(r) });
      expect(rows[1].action.group).to.eql({ followers: [{ ts: 100, rule: 'pre' }] });
    });

    // load() reads a capped window: an activity's begin or an op's first row can fall outside it
    it('a replayed activity member whose begin was cut stays out of the rules', () => {
      const g = new ActionGrouper();
      const member = opRow(1050, 'a', { id: 'u7' }, { k: 1 });
      member.action.group = { anchor: 500, rule: 'activity:apAdopt' };
      const end = opRow(1051, 'activity:end', { id: 'u8' }, { activityId: 'act-1' });
      end.action.group = { anchor: 500, rule: 'activity:apAdopt' };
      g.load([member, end]);
      const later = opRow(1052, 'f', { id: 'u9' }, { k: 1 });
      g.group(later);
      expect(later.action).to.not.have.property('group');
    });

    it('a replayed op row whose first row was cut keeps the op\'s window from that first row', () => {
      const g = new ActionGrouper();
      const kept = opRow(2000, 'policy:update', { id: 'x1', name: 'activity:apAdopt' });
      kept.action.group = { anchor: 100, rule: 'activity:apAdopt' };
      g.load([kept]);
      const late = opRow(2601, 'policy:update', { id: 'x1', name: 'activity:apAdopt' });
      g.group(late);
      expect(late.action.group).to.eql({ anchor: 2601, rule: 'activity:apAdopt' });
    });

    // a rule id equals an op name, so a saved group named like the op may come from a rule, not the op
    it('replay never joins two ops a rule grouped while op grouping was off', () => {
      const g = new ActionGrouper();
      const first = opRow(100, 'policy:create', { id: 'd1', name: 'dmz-save' });
      first.action.group = { anchor: 100, rule: 'dmz-save' };
      const second = opRow(101, 'policy:create', { id: 'd2', name: 'dmz-save' });
      second.action.group = { anchor: 100, rule: 'dmz-save' };
      g.load([first, second]);
      const next = opRow(102, 'policy:update', { id: 'd2', name: 'dmz-save' });
      g.group(next);
      // a link to 101 would carry 101's saved link to the other op's row at 100
      expect(next.action.group).to.eql({ anchor: 102, rule: 'dmz-save' });
    });

    it('a replayed activity end closes its op even when the begin was cut', () => {
      const g = new ActionGrouper();
      const member = opRow(110, 'policy:update', { id: 'a1', name: 'activity:import' });
      member.action.group = { anchor: 100, rule: 'activity:import' };
      const end = opRow(120, 'activity:end', { id: 'a1', name: 'activity:import' }, { activityId: 'act-2' });
      end.action.group = { anchor: 100, rule: 'activity:import' };
      g.load([member, end]);
      const after = opRow(130, 'policy:update', { id: 'a1', name: 'activity:import' });
      g.group(after);
      expect(after.action.group).to.eql({ anchor: 130, rule: 'activity:import' });
    });

    it('an op whose first row was cut starts over after a restart, whatever the replay holds', () => {
      const g = new ActionGrouper();
      const kept = opRow(200, 'policy:update', { id: 'x2', name: 'qos-rule-edit' });
      kept.action.group = { anchor: 100, rule: 'qos-rule-edit' };
      g.load([kept]);
      const soon = opRow(250, 'policy:update', { id: 'x2', name: 'qos-rule-edit' });
      g.group(soon);
      expect(soon.action.group).to.eql({ anchor: 250, rule: 'qos-rule-edit' });
    });

    it('a replayed end under an unnamed op leaves no op of its flow open when the begin was cut', () => {
      const g = new ActionGrouper();
      const member = opRow(110, 'policy:update', { id: 'a3', name: 'activity:import' });
      member.action.group = { anchor: 100, rule: 'activity:import' };
      const end = opRow(120, 'activity:end', { id: 'a3' }, { activityId: 'act-3' });
      end.action.group = { anchor: 100, rule: 'activity:import' };
      g.load([member, end]);
      const after = opRow(130, 'policy:update', { id: 'a3', name: 'activity:import' });
      g.group(after);
      expect(after.action.group).to.eql({ anchor: 130, rule: 'activity:import' });
    });

    it('a replayed end under another op still closes its activity', () => {
      const g = new ActionGrouper();
      const begin = opRow(100, 'activity:begin', { id: 'A', name: 'activity:import' }, { activityId: 'flow', kind: 'import' });
      const end = opRow(110, 'activity:end', { id: 'B', name: 'activity:import' }, { activityId: 'flow' });
      end.action.group = { anchor: 100, rule: 'activity:import' };
      g.load([begin, end]);
      const later = row(120, 'f', { k: 9 });
      g.group(later);
      expect(later.action).to.not.have.property('group');
    });

    // saved links the current grouper would not make (a rule while op grouping was off, a cut window) lead
    // to rows of other actions: no new row may link to such a row
    it('replay reuses no row whose saved group the grouper would not make again', () => {
      const g = new ActionGrouper();
      const a = row(100, 'a', { k: 1 });
      const ruled = opRow(101, 'policy:update', { id: 'B', name: 'qos-rule-edit' });
      ruled.action.group = { anchor: 100, rule: 'legacy-rule' };
      const collector = opRow(200, 'policy:update', { id: 'C', name: 'dmz-save' });
      collector.action.group = { anchor: 200, rule: 'dmz-save', followers: [{ ts: 150, rule: 'pre' }] };
      g.load([a, ruled, collector]);
      const b2 = opRow(102, 'policy:update', { id: 'B', name: 'qos-rule-edit' });
      const c2 = opRow(201, 'policy:update', { id: 'C', name: 'dmz-save' });
      [b2, c2].forEach(r => g.group(r));
      expect(b2.action.group).to.eql({ anchor: 102, rule: 'qos-rule-edit' });
      expect(c2.action.group).to.eql({ anchor: 201, rule: 'dmz-save' });
    });

    it('a replayed untagged row linked to a named op row is no rule anchor', () => {
      const g = new ActionGrouper();
      const named = opRow(100, 'x', { id: 'N', name: 'dmz-save' });
      named.action.group = { anchor: 100, rule: 'dmz-save' };
      const linked = row(101, 'a', { k: 1 });
      linked.action.group = { anchor: 100, rule: 'pf' };
      g.load([named, linked]);
      const later = row(102, 'f', { k: 1 });
      g.group(later);
      expect(later.action).to.not.have.property('group');
    });

    it('keeps at most a bounded number of open ops per phone', () => {
      const g = new ActionGrouper();
      for (let i = 0; i < 300; i++) g.group(opRow(100 + i / 100, 'policy:update', { id: `burst-${i}`, name: 'dmz-save' }));
      expect(g.phone('phone-a').ops.size).to.be.at.most(64);
    });

    it('rules never join an unnamed op row with a named op row, either way', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'a', { id: 'n1', name: 'x' }, { k: 1 }), opRow(101, 'f', { id: 'u5' }, { k: 1 }),
        opRow(200, 'a', { id: 'u6' }, { k: 2 }), opRow(201, 'f', { id: 'n2', name: 'y' }, { k: 2 })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
      expect(rows[3].action.group).to.eql({ anchor: 201, rule: 'y' });
    });

    it('op rows never link with rule rows', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'a', { id: 'o4', name: 'x' }, { k: 1 }), row(101, 'f', { k: 1 })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
    });

    it('different ops stay apart', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'p', { id: 'o5', name: 'x' }), opRow(101, 'p', { id: 'o6', name: 'x' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 101, rule: 'x' });
    });

    it('keeps a named other op out of an open activity', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'act1', kind: 'import' }), opRow(101, 'p', { id: 'o7', name: 'qos-rule-edit' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 101, rule: 'qos-rule-edit' });
    });

    it('folds an unnamed op and the activity\'s own op into an open activity', () => {
      const g = new ActionGrouper();
      const act = { id: 'act2', name: 'activity:import' };
      const rows = [opRow(100, 'activity:begin', act, { activityId: 'act2', kind: 'import' }), opRow(101, 'p', { id: 'o8' }),
        opRow(102, 'p', act), row(103, 'p', {})];
      rows.forEach(r => g.group(r));
      for (const r of rows.slice(1)) expect(r.action.group).to.eql({ anchor: 100, rule: 'activity:import' });
    });

    it('activity end closes the op group', () => {
      const g = new ActionGrouper();
      const act = { id: 'act3', name: 'activity:import' };
      const rows = [opRow(100, 'activity:begin', act, { activityId: 'act3', kind: 'import' }), opRow(101, 'p', act),
        opRow(102, 'activity:end', act, { activityId: 'act3', result: 'success' }), opRow(103, 'p', act)];
      rows.forEach(r => g.group(r));
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
      expect(rows[3].action.group).to.eql({ anchor: 103, rule: 'activity:import' });
    });

    it('op.enabled false runs the rules', () => {
      withRules(LINK, { op: { enabled: false } });
      const g = new ActionGrouper();
      const rows = [opRow(100, 'a', { id: 'o9', name: 'x' }, { k: 1 }), opRow(101, 'f', { id: 'o10', name: 'y' }, { k: 1 })];
      rows.forEach(r => g.group(r));
      expect(rows[0].action).to.not.have.property('group');
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'pf' });
    });

    it('op group closes after maxSec', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'p', { id: 'o11', name: 'x' }), opRow(800, 'p', { id: 'o11', name: 'x' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 800, rule: 'x' });
    });

    it('idleSecByKind keeps an AP adoption open past idleSec', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'ap1', kind: 'apAdopt' }), row(1000, 'p', {}),
        row(2000, 'activity:end', { activityId: 'ap1', result: 'success' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'activity:apAdopt' });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:apAdopt' });
    });

    it('an activity kind named after an Object property still closes', () => {
      const g = new ActionGrouper();
      const act = { id: 'pk1', name: 'activity:__proto__' };
      const rows = [opRow(100, 'activity:begin', act, { activityId: 'pk1', kind: '__proto__' }), row(800, 'p', {}),
        opRow(900, 'p', { id: 'pk2', name: 'activity:constructor' }), opRow(1600, 'p', { id: 'pk2', name: 'activity:constructor' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
      expect(rows[3].action.group).to.eql({ anchor: 1600, rule: 'activity:constructor' });
      expect(g.phone('phone-a').ops.size).to.be.at.most(1);
    });

    it('an end carrying another op leaves that op\'s group alone', () => {
      const g = new ActionGrouper();
      const act = { id: 'e1', name: 'activity:import' };
      const other = { id: 'e2', name: 'dmz-save' };
      const rows = [opRow(100, 'p', other), opRow(101, 'activity:begin', act, { activityId: 'e1', kind: 'import' }),
        opRow(102, 'activity:end', other, { activityId: 'e1', result: 'success' }), opRow(103, 'p', other)];
      rows.forEach(r => g.group(r));
      expect(rows[3].action.group).to.eql({ anchor: 100, rule: 'dmz-save' });
    });

    it('one op id under two names does not join', () => {
      const g = new ActionGrouper();
      const rows = [opRow(100, 'p', { id: 'n1', name: 'qos-rule-edit' }), opRow(101, 'p', { id: 'n1', name: 'dmz-save' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
    });

    it('an op with the activity\'s id under another name stays out of it', () => {
      const g = new ActionGrouper();
      const act = { id: 'n2', name: 'activity:import' };
      const rows = [opRow(100, 'activity:begin', act, { activityId: 'n2', kind: 'import' }), opRow(101, 'p', { id: 'n2', name: 'dmz-save' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
    });

    it('a rules change drops what was grouped under the old ones', () => {
      const g = new ActionGrouper();
      g.group(opRow(100, 'p', { id: 'c1', name: 'x' }));
      withRules(LINK, { activity: { idleSec: 60, maxSec: { default: 5 } } });
      const r = opRow(110, 'p', { id: 'c1', name: 'x' });
      g.group(r);
      expect(r.action.group).to.eql({ anchor: 110, rule: 'x' });
    });

    it('load rebuilds an open op group', () => {
      const g = new ActionGrouper();
      // as the box saved it, with its group
      const saved = opRow(100, 'p', { id: 'o12', name: 'x' });
      saved.action.group = { anchor: 100, rule: 'x' };
      g.load([saved]);
      const r = opRow(110, 'p', { id: 'o12', name: 'x' });
      g.group(r);
      expect(r.action.group).to.eql({ anchor: 100, rule: 'x' });
    });
  });

  it('reads [] and * in paths', () => {
    const v = ActionGrouper.values({ a: { n: { x: [{ id: 1 }, { id: 2 }], y: [{ id: 3 }] } } }, 'a.n.*[].id');
    expect(v).to.eql([1, 2, 3]);
  });
});
