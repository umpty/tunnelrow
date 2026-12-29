import { invoke } from '@tauri-apps/api/core';
import { z } from './shape.ts';

const condition = z.enum([
  'off',
  'waiting',
  'looking-up',
  'connecting',
  'on',
  'lost',
  'asks',
  'ended',
]);
export type Condition = z.infer<typeof condition>;

const guard = z.enum(['while-on', 'always', 'never']);
export type Guard = z.infer<typeof guard>;

const question = z.union([
  z.object({
    text: z.object({
      purpose: z.enum(['user', 'password', 'shared-secret', 'passphrase']),
      user: z.string().nullable(),
      reason: z.string().optional(),
    }),
  }),
  z.object({ code: z.object({ text: z.string() }) }),
  z.object({
    certificate: z.object({
      fingerprint: z.string(),
      subject: z.string(),
      issuer: z.string(),
      problem: z.string(),
    }),
  }),
  z.object({ browser: z.object({ address: z.string() }) }),
  z.object({
    change: z.object({
      domains: z.array(z.string()),
      wants: z.array(z.string()),
      wants_in_all: z.number(),
      networks: z.array(z.string()),
      in_all: z.number(),
      gone: z.array(z.string()),
      names: z.boolean(),
    }),
  }),
]);
export type Question = z.infer<typeof question>;

const asked = z.object({ name: z.string(), number: z.number(), question });
export type Asked = z.infer<typeof asked>;

/** What the service hears about a question. */
export type Reply =
  | { readonly text: { readonly text: string; readonly keep: boolean } }
  | { readonly trust: object }
  | { readonly opened: object }
  | { readonly agree: object }
  | { readonly cancel: object };

const line = z.object({
  name: z.string(),
  group: z.string().optional(),
  hops: z.array(z.object({ name: z.string(), condition })),
  servers: z.array(z.string()),
  kind: z.string().optional(),
  condition,
  networks: z.array(z.string()),
  networks_in_all: z.number(),
  dns: z.array(z.string()),
  guard,
  since: z.number().optional(),
  received: z.number(),
  sent: z.number(),
  open: z.boolean().default(false),
  unasked: z.boolean().default(false),
  asked: asked.optional(),
  /** How its server called itself when it proved who it is. */
  proved: z.string().optional(),
  /** Words of the service. A newer one can have more of them. */
  warnings: z.array(z.string()).default([]),
  problem: z.string().optional(),
});
export type Line = z.infer<typeof line>;

const status = z.object({
  version: z.string(),
  lines: z.array(line),
  network: z.string().nullable(),
  guarded: z.boolean(),
  dns_outside: z.boolean(),
  disturbed: z.boolean().default(false),
  disturbed_ago: z.number().optional(),
  closed: z.boolean().default(false),
  problem: z.string().nullable(),
});
export type Status = z.infer<typeof status>;

/** What the window knows: the program itself, and the service when it runs. */
const news = z.object({
  version: z.string(),
  status: status.nullable(),
  /** The service does not answer, and nothing of what belongs in a VPN gets out. */
  held: z.boolean().default(false),
  trouble: z.string().nullable(),
  /** What can be added without a file. */
  kinds: z.array(z.string()).default([]),
  /** What of that can be changed later. */
  changes: z.array(z.string()).default([]),
});
export type News = z.infer<typeof news>;

const target = z.union([
  z.object({ through: z.string() }),
  z.literal('direct'),
  z.literal('block'),
]);
export type Target = z.infer<typeof target>;

const rule = z.object({
  what: z.object({ networks: z.array(z.string()) }),
  to: target,
  guard: guard.nullable(),
});
export type Rule = z.infer<typeof rule>;

const settings = z.object({
  rules: z.array(rule),
  otherwise: z.object({ target: target.nullable(), guard: guard.nullable() }),
  chains: z.array(z.object({ name: z.string(), hops: z.array(z.string()) })),
  guards: z.record(z.string(), guard),
});
export type Settings = z.infer<typeof settings>;

const kept = z.object({ settings, version: z.number() });
export type Kept = z.infer<typeof kept>;

const answer = z.object({
  address: z.string(),
  network: z.string(),
  way: target,
  reason: z.union([
    z.object({ rule: z.number() }),
    z.object({ own: z.string() }),
    z.literal('local'),
    z.literal('router'),
    z.literal('otherwise'),
  ]),
});
export type Answer = z.infer<typeof answer>;

const outcome = z.object({
  file: z.string(),
  added: z.object({ name: z.string() }).optional(),
  left_out: z.array(
    z.object({
      line: z.number(),
      key: z.string(),
      value: z.string(),
      script: z.boolean(),
      unknown: z.boolean(),
      warning: z.boolean().default(false),
    }),
  ),
  problem: z.string().optional(),
});
export type Outcome = z.infer<typeof outcome>;

/** What somebody said about a VPN that no file describes. */
export type Described = {
  readonly kind: string;
  readonly name: string;
  readonly group?: string | null;
  readonly says: Readonly<Record<string, unknown>>;
};

const form = z.object({
  kind: z.string(),
  name: z.string(),
  group: z.string().nullable(),
  says: z.record(z.string(), z.unknown()),
  kept: z.array(z.string()),
});
export type Form = z.infer<typeof form>;

/** What went wrong, in the words of the service. */
class Trouble extends Error {}

async function call<T>(shape: z.ZodType<T>, name: string, input: object = {}): Promise<T> {
  let result: unknown;
  try {
    result = await invoke('call', { name, input });
  } catch (error) {
    throw new Trouble(String(error), { cause: error });
  }
  return shape.parse(result);
}

const nothing = z.unknown();

export const core = {
  news: () => call(news, 'news'),
  settings: () => call(kept, 'settings'),
  arrange: (input: Kept) => call(nothing, 'arrange', input),
  turnOn: (name: string) => call(nothing, 'on', { names: [name] }),
  turnOff: (name: string) => call(nothing, 'off', { names: [name] }),
  answer: (input: { name: string; number: number; answer: Reply }) =>
    call(nothing, 'answer', input),
  /** Opens the address of a question in the browser. The program looks it up itself. */
  browse: (name: string, number: number) => call(nothing, 'browse', { name, number }),
  allOff: () => call(nothing, 'all-off'),
  add: (input: Described) => call(nothing, 'add', input),
  /** Puts another description in the place of one that is there. */
  change: (input: Described) => call(nothing, 'change', input),
  form: (name: string) => call(form, 'form', { name }),
  remove: (name: string) => call(nothing, 'remove', { name }),
  which: (address: string) => call(answer, 'which', { address }),
  exit: (name: string) => call(z.object({ address: z.string() }), 'exit', { name }),
  /** Opens the dialog of the system. Nothing when somebody closes it. */
  choose: () => call(z.array(outcome), 'choose'),
  dropped: (paths: readonly string[]) => call(z.array(outcome), 'bring', { paths }),
  pasted: (name: string, text: string) => call(z.array(outcome), 'paste', { name, text }),
  install: () => call(nothing, 'install'),
  openInternet: () => call(nothing, 'open-internet'),
};
