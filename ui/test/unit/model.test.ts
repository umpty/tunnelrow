import { describe, expect, test } from 'vitest';
import type { Line, News, Status } from '../../src/core.ts';
import {
  amount,
  arrived,
  carries,
  condition,
  groups,
  guard,
  hosts,
  lasting,
  moved,
  networks,
  notes,
  report,
  sentence,
  speed,
  state,
  target,
  targets,
  value,
  where,
  withChain,
  withGuard,
  withHops,
  withoutChain,
  withRule,
} from '../../src/model.ts';

const line = (name: string, more: Partial<Line> = {}): Line => ({
  name,
  open: false,
  warnings: [],
  unasked: false,
  hops: [],
  servers: [],
  condition: 'off',
  networks: [],
  networks_in_all: 0,
  dns: [],
  guard: 'while-on',
  received: 0,
  sent: 0,
  ...more,
});

test('amounts are short', () => {
  expect([0, 999, 1000, 1_290_000, 5e15].map(amount)).toEqual([
    '0 B',
    '999 B',
    '1.0 kB',
    '1.2 MB',
    '5000.0 TB',
  ]);
});

test('chains come first, then groups by name', () => {
  const hops = [{ name: 'a', condition: 'on' as const }];
  const all = groups([
    line('a', { group: 'z' }),
    line('b'),
    line('c', { hops }),
    line('d', { group: 'z' }),
  ]);
  expect(all.map((group) => [group.name, group.lines.map((member) => member.name)])).toEqual([
    ['Chains', ['c']],
    ['VPNs', ['b']],
    ['z', ['a', 'd']],
  ]);
  expect(groups([line('a')])).toHaveLength(1);
});

test('a target survives being a choice', () => {
  for (const kept of [null, 'direct', 'block', { through: 'direct route' }] as const) {
    expect(target(value(kept))).toEqual(kept);
  }
  expect(targets([line('a')]).map(([chosen]) => chosen)).toEqual(['a', '-direct', '-block']);
  expect([guard('always'), guard('-vpn')]).toEqual(['always', null]);
});

test('reads networks and refuses the rest', () => {
  expect(networks(' 10.9.0.0/16, 192.0.2.7\nfd00::/8 ::1')).toEqual([
    '10.9.0.0/16',
    '192.0.2.7/32',
    'fd00::/8',
    '::1/128',
  ]);
  for (const bad of ['', ' , ', 'example.com', '10.9.0.0/16 x', '10.9']) {
    expect(networks(bad)).toBeUndefined();
  }
});

test('moves one and leaves the others in order', () => {
  expect(moved(['a', 'b', 'c'], 2, 0)).toEqual(['c', 'a', 'b']);
  expect(moved(['a', 'b', 'c'], 0, 1)).toEqual(['b', 'a', 'c']);
});

test('says where an address goes and why', () => {
  const network = '10.0.0.0/8';
  const say = (
    way: Parameters<typeof where>[0]['way'],
    reason: Parameters<typeof where>[0]['reason'],
  ) => where({ address: '10.0.0.1', network, way, reason });
  expect(say({ through: 'work' }, { own: 'work' })).toBe(
    'Through work, network 10.0.0.0/8 of work',
  );
  expect(say('direct', 'local')).toBe('Direct, own network 10.0.0.0/8');
  expect(say('block', { rule: 2 })).toBe('Blocked, rule 2');
  expect(say('direct', 'otherwise')).toBe('Direct, everything else');
});

describe('notes', () => {
  const status: Status = {
    version: '1',
    lines: [],
    network: 'en0',
    guarded: false,
    dns_outside: false,
    disturbed: false,
    closed: false,
    problem: null,
  };
  const say = (news: News) => notes(news).map((note) => note.text);

  test('nothing when all is well', () => {
    expect(
      say({ version: '1', status, trouble: null, held: false, kinds: [], changes: [] }),
    ).toEqual([]);
  });

  test('a service that is not there or is old can be installed', () => {
    const [gone] = notes({
      version: '1',
      status: null,
      trouble: null,
      held: false,
      kinds: [],
      changes: [],
    });
    expect(gone).toMatchObject({ isTrouble: true, action: 'install' });
    const [old] = notes({
      version: '2',
      status,
      trouble: null,
      held: false,
      kinds: [],
      changes: [],
    });
    expect(old).toMatchObject({ action: 'update' });
  });

  test('everything that is wrong', () => {
    const bad = { ...status, network: null, dns_outside: true, problem: 'no way' };
    expect(
      say({ version: '1', status: bad, trouble: null, held: false, kinds: [], changes: [] }),
    ).toEqual(['no way', 'No network', 'Names are looked up outside the VPN']);
  });
});

test('tells about problems, scripts and what has no effect', () => {
  const left = (key: string, script: boolean, unknown = false, warning = '') => ({
    line: 3,
    key,
    value: warning,
    script,
    unknown,
    warning: warning !== '',
  });
  expect(
    report([
      {
        file: 'a',
        added: { name: 'a' },
        left_out: [
          left('PostUp', true),
          left('Table', false),
          left('x', false, true),
          left('remote', false, false, 'nobody checks the server'),
        ],
      },
      { file: 'b', left_out: [], problem: 'line 1: no' },
    ]),
  ).toEqual([
    'a: script left out, line 3 (PostUp)',
    'a: no effect here, line 3 (x)',
    'a: remote: nobody checks the server',
    'b: line 1: no',
  ]);
});

test('chains come and go', () => {
  const settings = {
    rules: [],
    otherwise: { target: null, guard: null },
    chains: [],
    guards: {},
  };
  const made = withChain(settings, 'both', ['a', 'b']);
  expect(made.chains).toEqual([{ name: 'both', hops: ['a', 'b'] }]);
  expect(withHops(made, 'both', ['b', 'a', 'c']).chains[0]?.hops).toEqual(['b', 'a', 'c']);
  expect(withHops(made, 'other', ['b']).chains).toEqual(made.chains);
  expect(withoutChain(made, 'both').chains).toEqual([]);
  expect(state('looking-up')).toBe('Looking up');
});

test('says how long something is on in two units', () => {
  expect([20, 60, 8040, 86_400, 90_000, 7200].map(lasting)).toEqual([
    'less than a minute',
    '1 min',
    '2 h 14 min',
    '1 d',
    '1 d 1 h',
    '2 h',
  ]);
  expect(condition(line('a', { condition: 'on', since: 61 }))).toBe('On for 1 min');
  expect(condition(line('a', { condition: 'on' }))).toBe('On');
  expect(condition(line('a', { condition: 'lost', since: 61 }))).toBe('No answer');
});

test('a VPN shows the rules through it, the rest, and its own networks', () => {
  const rule = (to: 'direct' | { through: string }, network: string) => ({
    what: { networks: [network] },
    to,
    guard: null,
  });
  const settings = {
    rules: [rule('direct', '1.1.1.1/32'), rule({ through: 'a' }, '10.9.0.0/16')],
    otherwise: { target: { through: 'a' }, guard: null },
    chains: [],
    guards: {},
  };
  const own = line('a', { networks: ['10.0.0.0/8'], networks_in_all: 3 });
  expect(carries(own, settings)).toEqual([
    { place: 2, text: '10.9.0.0/16' },
    { text: 'Everything without a rule' },
    { text: 'Its own networks: 10.0.0.0/8, 2 more' },
  ]);
  expect(carries(line('b'), settings)).toEqual([]);
  expect(withRule(settings, rule('direct', '2.2.2.2/32')).rules).toHaveLength(3);
  expect(withGuard(settings, 'a', 'never').guards).toEqual({ a: 'never' });
});

const empty = { rules: [], otherwise: { target: null, guard: null }, chains: [], guards: {} };

test('words of the service begin as a sentence, and names stay', () => {
  expect(
    ['its server is gone', 'work: connecting', 'one.example: no', 'No', 'home was added'].map(
      sentence,
    ),
  ).toEqual(['Its server is gone', 'work: connecting', 'one.example: no', 'No', 'Home was added']);
  expect(hosts(['203.0.113.1:500', '203.0.113.1:4500', '[fd00::1]:51820', 'a.example:1'])).toBe(
    '203.0.113.1, fd00::1, a.example',
  );
  expect(
    ['0.0.0.0/0', '::/0'].map((all) => carries(line('a', { networks: [all] }), empty)),
  ).toEqual([[{ text: 'Everything' }], [{ text: 'Everything' }]]);
  expect([[], ['a'], ['a', 'b']].map(arrived)).toEqual([
    'Nothing was added',
    'a was added',
    '2 VPNs added',
  ]);
});

test('a speed is only said when it was measured', () => {
  expect(speed(1000, 5000, 2)).toBe('2.0 kB/s');
  expect(speed(1000, 5000, 0)).toBe('');
  expect(speed(5000, 0, 1)).toBe('');
});

test('says what holds the traffic, and what to do about it', () => {
  const status = {
    version: '1.0.0',
    lines: [line('work', { unasked: true })],
    network: 'en0',
    guarded: true,
    dns_outside: false,
    disturbed: true,
    closed: true,
    problem: 'state.json is damaged',
  };
  const list = notes({
    version: '1.0.0',
    status,
    trouble: null,
    held: false,
    kinds: [],
    changes: [],
  });
  expect(list.map(({ text }) => text)).toEqual([
    'state.json is damaged',
    'Another program switched the protection off. It is on again',
  ]);
  expect(list[0]?.action).toBe('empty');
});
