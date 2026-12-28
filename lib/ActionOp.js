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
'use strict';

const _ = require('lodash');

// the App tags each set/cmd with the user action it belongs to, data.op = {id, name} (firecommit#3550).
// It is stored as sent in the action history and forwarded to MSP, so only these two fields survive,
// as short plain tokens
const TOKEN = /^[A-Za-z0-9_:-]{1,64}$/;
const valid = (v) => _.isString(v) && TOKEN.test(v);

function normalize(data) {
  if (!_.isPlainObject(data) || !_.has(data, 'op')) return data;
  const op = data.op;
  const out = _.omit(data, 'op');
  if (!_.isPlainObject(op) || !valid(op.id)) return out;
  // a name sent but unusable says the op is not what the App meant: drop it whole, never keep it as unnamed
  if (_.has(op, 'name') && !valid(op.name)) return out;
  out.op = { id: op.id };
  if (_.has(op, 'name')) out.op.name = op.name;
  return out;
}

module.exports = { normalize };
