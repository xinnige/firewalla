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
const ActionPlugin = require('../sensor/ActionPlugin.js');
const rclient = require('../util/redis_manager').getRedisClient();

// an in-memory action:history, so the replay test never touches the box's own rows
function fakeHistory(entries) {
  const sorted = entries.slice().sort((a, b) => a[0] - b[0]);
  const bound = (v) => v === '+inf' ? Infinity : v === '-inf' ? -Infinity : Number(v);
  const limit = (args, list) => {
    const i = args.findIndex(a => String(a).toUpperCase() === 'LIMIT');
    return i < 0 ? list : list.slice(Number(args[i + 1]), Number(args[i + 1]) + Number(args[i + 2]));
  };
  return {
    zrangebyscoreAsync: async (key, min, max, ...args) =>
      limit(args, sorted.filter(([s]) => s >= bound(min) && s <= bound(max))).map(([, r]) => r),
    zrevrangebyscoreAsync: async (key, max, min, ...args) =>
      limit(args, sorted.filter(([s]) => s >= bound(min) && s <= bound(max)).reverse()).map(([, r]) => r),
  };
}

describe('ActionPlugin grouper replay', function () {
  this.timeout(30000);
  let saved;
  beforeEach(() => { saved = { zr: rclient.zrangebyscoreAsync, zrev: rclient.zrevrangebyscoreAsync } });
  afterEach(() => { rclient.zrangebyscoreAsync = saved.zr; rclient.zrevrangebyscoreAsync = saved.zrev });

  it('does not reopen an activity whose end lies past the first 5000 rows of the lookback', async () => {
    const now = Date.now() / 1000;
    const rec = (ts, eid, item, value) => [ts, JSON.stringify({ ts, id: `r-${ts}`, success: true, appInfo: { eid },
      action: { mtype: 'cmd', item, value } })];
    const entries = [rec(now - 1000, 'phone-a', 'activity:begin', { activityId: 'a1', kind: 'apAdopt' })];
    // rows of another phone that no rule follows, so the replay stays quick
    for (let i = 0; i < 5000; i++) entries.push(rec(now - 900 + i * 0.1, 'phone-b', 'test:replay-filler', {}));
    entries.push(rec(now - 100, 'phone-a', 'activity:end', { activityId: 'a1', kind: 'apAdopt', result: 'success' }));
    Object.assign(rclient, fakeHistory(entries));

    const plugin = new ActionPlugin({});
    await plugin.loadGrouper();
    const later = { ts: now, id: 'r-later', appInfo: { eid: 'phone-a' }, action: { mtype: 'cmd', item: 'policy:create', value: {} } };
    plugin.grouper.group(later);
    expect(later.action).to.not.have.property('group');
  });
});
