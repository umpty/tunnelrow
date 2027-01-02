import type {
  Answer,
  Condition,
  Guard,
  Line,
  News,
  Outcome,
  Rule,
  Settings,
  Target,
} from './core.ts';

const units = ['B', 'kB', 'MB', 'GB', 'TB'] as const;

/** An amount of bytes with at most one digit behind the point. */
export function amount(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${unit === 0 ? value : (Math.floor(value * 10) / 10).toFixed(1)} ${units[unit]}`;
}

const states: Readonly<Record<Condition, string>> = {
  off: 'Off',
  waiting: 'No network',
  'looking-up': 'Looking up',
  connecting: 'Connecting',
  on: 'On',
  lost: 'No answer',
  asks: 'Waits for you',
  ended: 'Ended',
};

export function state(condition: Condition): string {
  return states[condition];
}

/** It is switched on and does not work, and will not without somebody. */
export function isBroken(now: Condition): boolean {
  return now === 'lost' || now === 'ended' || now === 'asks';
}

export type Option = readonly [string, string];

export type Group = { readonly name: string; readonly lines: readonly Line[] };

/** The chains, then the VPNs by group. Those without a group come first. */
export function groups(lines: readonly Line[]): readonly Group[] {
  const all = new Map<string, Line[]>();
  const chains = lines.filter((line) => line.hops.length > 0);
  for (const line of lines.filter((other) => other.hops.length === 0)) {
    const name = line.group ?? '';
    all.set(name, [...(all.get(name) ?? []), line]);
  }
  const named = [...all].sort(([one], [other]) => one.localeCompare(other));
  const rest = named.map(([name, members]) => ({ name: name || 'VPNs', lines: members }));
  return chains.length > 0 ? [{ name: 'Chains', lines: chains }, ...rest] : rest;
}

/** A target as the value of a choice. Names of VPNs cannot start with a dash. */
export function value(target: Target | null): string {
  if (target === null) {
    return '-own';
  }
  return typeof target === 'string' ? `-${target}` : target.through;
}

export function target(chosen: string): Target | null {
  switch (chosen) {
    case '-own':
      return null;
    case '-direct':
      return 'direct';
    case '-block':
      return 'block';
    default:
      return { through: chosen };
  }
}

export function targets(lines: readonly Line[]): readonly Option[] {
  return [
    ...lines.map((line): Option => [line.name, line.name]),
    ['-direct', 'Direct'],
    ['-block', 'Blocked'],
  ];
}

export const guards: readonly Option[] = [
  ['while-on', 'Stop the traffic'],
  ['always', 'Stop it, also when off'],
  ['never', 'Go directly'],
];

/** For a rule, which can leave it to its VPN. */
export const ruleGuards: readonly Option[] = [['-vpn', 'As its VPN'], ...guards];

const known: readonly Guard[] = ['while-on', 'always', 'never'];

export function guard(chosen: string): Guard | null {
  return known.find((one) => one === chosen) ?? null;
}

const four = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/;
const six = /^[\da-f:.]*:[\da-f:.]*(\/\d{1,3})?$/i;

/** The networks in a text. Nothing when a part of it is not one: the service then has the last word on the rest. */
export function networks(text: string): readonly string[] | undefined {
  const parts = text.split(/[\s,]+/).filter((part) => part !== '');
  const fits = (part: string): boolean => {
    const [address = '', length] = part.split('/');
    const most = address.includes(':') ? 128 : 32;
    const isSmall = address.includes(':') || address.split('.').every((byte) => Number(byte) < 256);
    return (four.test(part) || six.test(part)) && isSmall && Number(length ?? 0) <= most;
  };
  if (parts.length === 0 || !parts.every(fits)) {
    return undefined;
  }
  return parts.map((part) =>
    part.includes('/') ? part : `${part}/${part.includes(':') ? 128 : 32}`,
  );
}

const warned = new Map([
  ['weak', 'Weak encryption'],
  ['unproven', 'Server could not be verified'],
  ['beside', 'Another program uses IPsec'],
  ['same-port', 'Shares its port with another program'],
]);

/** What is not as safe as it could be. One that this window does not know is shown as the service calls it. */
export function warnings(line: Line): readonly string[] {
  return line.warnings.map((warning) => warned.get(warning) ?? warning);
}

export function moved<T>(list: readonly T[], from: number, to: number): T[] {
  const copy = [...list];
  copy.splice(to, 0, ...copy.splice(from, 1));
  return copy;
}

export function where(answer: Answer): string {
  const way =
    answer.way === 'direct'
      ? 'Direct'
      : answer.way === 'block'
        ? 'Blocked'
        : `Through ${answer.way.through}`;
  return `${way}, ${why(answer)}`;
}

function why({ reason, network }: Answer): string {
  if (reason === 'otherwise') {
    return 'everything else';
  }
  if (reason === 'router') {
    return 'the router of this network';
  }
  if (reason === 'local') {
    return `own network ${network}`;
  }
  return 'rule' in reason ? `rule ${reason.rule}` : `network ${network} of ${reason.own}`;
}

export type Note = {
  readonly text: string;
  readonly isTrouble: boolean;
  readonly action?: 'install' | 'update' | 'empty' | 'open' | 'close';
};

/** The time of the day that was so many seconds ago. */
function clock(ago: number): string {
  const at = new Date(Date.now() - ago * 1000);
  return at.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

/** Words of the service as a sentence. A name in front stays as it is. */
export function sentence(text: string): string {
  return /^[a-z]+[ ,]/.test(text) ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

/** The servers without their ports, each once. */
export function hosts(servers: readonly string[]): string {
  const bare = servers.map((server) => server.replace(/:\d+$/, '').replace(/^\[(.*)\]$/, '$1'));
  return [...new Set(bare)].join(', ');
}

/** What has to be known at once, above everything else. */
export function notes(news: News): readonly Note[] {
  const { status, trouble, version } = news;
  if (status === null && news.held) {
    const text = 'tunnelrow does not run and holds the internet closed';
    return [{ text, isTrouble: true, action: 'open' }];
  }
  if (status === null) {
    return [{ text: trouble ?? 'The service does not run', isTrouble: true, action: 'install' }];
  }
  const list: Note[] = [];
  if (status.version !== version) {
    list.push({
      text: `The service is version ${status.version}`,
      isTrouble: false,
      action: 'update',
    });
  }
  if (status.problem !== null) {
    list.push({
      text: status.problem,
      isTrouble: true,
      ...(status.closed ? { action: 'empty' as const } : {}),
    });
  }
  if (status.network === null) {
    list.push({ text: 'No network', isTrouble: false });
  }
  if (status.disturbed) {
    const at = status.disturbed_ago === undefined ? '' : ` at ${clock(status.disturbed_ago)}`;
    list.push({
      text: `Another program switched the protection off${at}. It is on again`,
      isTrouble: false,
      action: 'close',
    });
  }
  if (status.dns_outside) {
    list.push({ text: 'Names are looked up outside the VPN', isTrouble: false });
  }
  return list;
}

/** What to tell after files came in: problems, and scripts that were left out. */
export function report(outcomes: readonly Outcome[]): readonly string[] {
  return outcomes.flatMap((outcome) => [
    ...(outcome.problem === undefined ? [] : [`${outcome.file}: ${outcome.problem}`]),
    ...outcome.left_out
      .filter((left) => left.script || left.unknown || left.warning)
      .map((left) => {
        if (left.warning) {
          return `${outcome.file}: ${left.key}: ${left.value}`;
        }
        const what = left.script ? 'script left out' : 'no effect here';
        return `${outcome.file}: ${what}, line ${left.line} (${left.key})`;
      }),
  ]);
}

/** How many came in, for the title of that. */
export function arrived(names: readonly string[]): string {
  if (names.length === 0) {
    return 'Nothing was added';
  }
  return names.length === 1 ? `${names[0]} was added` : `${names.length} VPNs added`;
}

export function withChain(settings: Settings, name: string, hops: readonly string[]): Settings {
  return { ...settings, chains: [...settings.chains, { name, hops: [...hops] }] };
}

/** The settings with other VPNs in a chain. */
export function withHops(settings: Settings, name: string, hops: readonly string[]): Settings {
  const chains = settings.chains.map((chain) =>
    chain.name === name ? { name, hops: [...hops] } : chain,
  );
  return { ...settings, chains };
}

export function withGuard(settings: Settings, name: string, chosen: Guard): Settings {
  return { ...settings, guards: { ...settings.guards, [name]: chosen } };
}

export function withRule(settings: Settings, rule: Rule): Settings {
  return { ...settings, rules: [...settings.rules, rule] };
}

/** How long something is on, in at most two units. */
export function lasting(seconds: number): string {
  const parts = [
    [Math.floor(seconds / 86_400), 'd'],
    [Math.floor(seconds / 3600) % 24, 'h'],
    [Math.floor(seconds / 60) % 60, 'min'],
  ] as const;
  const first = parts.findIndex(([count]) => count > 0);
  if (first < 0) {
    return 'less than a minute';
  }
  return parts
    .slice(first, first + 2)
    .filter(([count]) => count > 0)
    .map(([count, unit]) => `${count} ${unit}`)
    .join(' ');
}

export function condition(line: Line): string {
  const { condition: now, since } = line;
  return now === 'on' && since !== undefined ? `On for ${lasting(since)}` : state(now);
}

export type Carried = { readonly place?: number; readonly text: string };

/** What goes through a VPN: rules by their place, the rest, and the networks of its file. */
export function carries(line: Line, settings: Settings): readonly Carried[] {
  const isHere = (to: Target | null): boolean =>
    to !== null && typeof to !== 'string' && to.through === line.name;
  const list: Carried[] = settings.rules.flatMap((rule, at) =>
    isHere(rule.to) ? [{ place: at + 1, text: rule.what.networks.join(', ') }] : [],
  );
  if (isHere(settings.otherwise.target)) {
    list.push({ text: 'Everything without a rule' });
  }
  const more = line.networks_in_all - line.networks.length;
  const own = [...line.networks, ...(more > 0 ? [`${more} more`] : [])].join(', ');
  if (line.networks.some((network) => /^(0\.0\.0\.0|::)\/0$/.test(network))) {
    list.push({ text: 'Everything' });
  } else if (own !== '') {
    list.push({ text: `Its own networks: ${own}` });
  }
  return list;
}

/** Bytes per second between two looks. Nothing without a time between them, or after a new start. */
export function speed(before: number, now: number, seconds: number): string {
  return seconds > 0 && now >= before ? `${amount(Math.round((now - before) / seconds))}/s` : '';
}

export function withoutChain(settings: Settings, name: string): Settings {
  return { ...settings, chains: settings.chains.filter((chain) => chain.name !== name) };
}
