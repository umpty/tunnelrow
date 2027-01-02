import { AxeBuilder } from '@axe-core/playwright';
import { test as base, expect, type Page } from '@playwright/test';

/** Stands where the program puts its door. It keeps state the way the service does, and notes what it was asked. */
function door({ kind, question }: { kind: string; question: unknown }): void {
  const vpn = (name: string, more = {}) => ({
    name,
    hops: [],
    servers: [`${name}.example.net:51820`],
    condition: 'off',
    networks: ['0.0.0.0/0', '::/0'],
    networks_in_all: 2,
    dns: ['10.2.0.1'],
    guard: 'while-on',
    received: 0,
    sent: 0,
    ...more,
  });
  const lines =
    kind === 'empty' || kind === 'closed'
      ? []
      : [
          vpn('work', {
            kind: 'l2tp',
            condition: 'on',
            since: 8040,
            networks: ['10.9.0.0/16'],
            networks_in_all: 1,
            ...(kind === 'weak'
              ? { warnings: ['weak', 'unproven', 'beside', 'later'], proved: 'vpn-3.example.net' }
              : {}),
            received: 48_200_000,
            sent: 3_100_000,
          }),
          vpn('nl-ams-wg-001', { group: 'Paid service' }),
          vpn('se-sto-wg-204', {
            group: 'Paid service',
            condition: 'lost',
            problem: 'no answer from the DNS server',
          }),
          ...(question === undefined
            ? []
            : [
                vpn('office', {
                  condition: 'asks',
                  asked: { name: 'office', number: 7, question },
                }),
              ]),
        ];
  /** What the next request of a kind is refused with. */
  const refuse: Record<string, string> = {};
  const state = {
    missing: kind === 'missing' || kind === 'held',
    held: kind === 'held',
    isEmpty: false,
    refuse,
    /** What a VPN says about itself in its form, and how long the service thinks about a change. */
    form: {
      kind: 'l2tp',
      name: 'work',
      group: null,
      says: {
        server: 'vpn.example.com',
        user: 'eva',
        networks: ['10.9.0.0/16'],
        domains: [],
        local_name: 'laptop',
        old_ciphers: false,
        plain_password: true,
      },
      kept: ['password'],
    },
    slow: 0,
    more: {},
    settings: { rules: [], otherwise: { target: null, guard: null }, chains: [], guards: {} },
  };
  const asked: unknown[] = [];
  Object.assign(window, { asked, made: { lines, state, sample: vpn('') } });
  const chained = () =>
    Object(state.settings).chains.map(({ name, hops }: { name: string; hops: string[] }) =>
      vpn(name, {
        servers: [],
        condition: 'connecting',
        dns: ['10.2.0.1'],
        hops: hops.map((hop, at) => ({ name: hop, condition: at === 0 ? 'on' : 'connecting' })),
      }),
    );
  const invoke = async (_: string, { name, input }: { name: string; input: never }) => {
    if (name !== 'news' && name !== 'settings') {
      asked.push([name, input]);
    }
    const { names, address, settings } = Object(input);
    const refused = state.refuse[name];
    if (refused !== undefined) {
      delete state.refuse[name];
      return Promise.reject(refused);
    }
    switch (name) {
      case 'news':
        return {
          version: '1.0.0',
          trouble: null,
          changes: ['l2tp'],
          kinds: kind === 'all' ? ['l2tp', 'fortigate', 'later'] : ['l2tp'],
          held: state.held,
          status: state.missing
            ? null
            : {
                version: '1.0.0',
                lines: [...lines, ...chained()],
                network: 'en0',
                guarded: true,
                dns_outside: false,
                closed: kind === 'closed' && !state.isEmpty,
                ...state.more,
                problem: kind === 'closed' && !state.isEmpty ? 'state.json is damaged' : null,
              },
        };
      case 'settings':
        return { settings: state.settings, version: 1 };
      case 'add':
        await new Promise((resolve) => setTimeout(resolve, state.slow));
        if (Object(input).name === 'work') {
          return Promise.reject('there is a VPN with this name already');
        }
        lines.push(vpn(Object(input).name, { networks: [], networks_in_all: 0, dns: [] }));
        return null;
      case 'form':
        return state.form;
      case 'change':
      case 'remove':
        return null;
      case 'bring':
        return Object(input).paths.map((file: string) => {
          lines.push(vpn(file));
          return { file, added: { name: file }, left_out: [] };
        });
      case 'arrange':
        state.settings = settings;
        return null;
      case 'all-off':
        state.isEmpty = true;
        return null;
      case 'open-internet':
        state.held = false;
        return null;
      case 'install':
        state.missing = false;
        return null;
      case 'on':
      case 'off':
        for (const line of lines.filter((other) => names.includes(other.name))) {
          line.condition = name;
        }
        return null;
      case 'answer':
        for (const line of lines.filter((other) => other.name === Object(input).name)) {
          Object.assign(line, { asked: undefined, condition: 'connecting' });
        }
        return null;
      case 'which':
        if (!/^[\d.]+$/.test(address)) {
          return Promise.reject('this is not an address');
        }
        return {
          address,
          network: '10.9.0.0/16',
          way: { through: 'work' },
          reason: { own: 'work' },
        };
      case 'exit':
        return { address: '203.0.113.1' };
      case 'paste':
        lines.push(vpn('home'));
        return [
          {
            file: 'home',
            added: { name: 'home' },
            left_out: [
              { line: 4, key: 'PostUp', value: 'x', script: true, unknown: false, warning: false },
            ],
          },
        ];
      default:
        return [];
    }
  };
  Object.assign(window, { __TAURI_INTERNALS__: { invoke } });
}

/** The built interface with a stand-in for the service. It fails when the page logs an error or asks anybody else. */
export const test = base.extend({
  page: async ({ page }, use) => {
    const problems: string[] = [];
    await page.route('http://tunnelrow.test/**', async (route) => {
      const { pathname } = new URL(route.request().url());
      await route.fulfill({ path: `dist${pathname === '/' ? '/index.html' : pathname}` });
    });
    page.on('request', (request) => {
      if (!request.url().startsWith('http://tunnelrow.test/')) {
        problems.push(`request to ${request.url()}`);
      }
    });
    page.on('console', (message) => {
      if (message.type() === 'error' || message.type() === 'warning') {
        problems.push(message.text());
      }
    });
    page.on('pageerror', (error) => problems.push(error.message));
    await use(page);
    expect(problems).toEqual([]);
  },
});

export async function open(page: Page, kind = 'full', question?: object): Promise<void> {
  await page.addInitScript(door, { kind, question });
  await page.goto('http://tunnelrow.test/');
  await expect(page.getByRole('navigation')).toBeVisible();
}

export function asked(page: Page): Promise<unknown> {
  return page.evaluate(() => Object(window).asked);
}

export async function accessible(page: Page): Promise<void> {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.map((one) => `${one.id}: ${one.nodes[0]?.html}`)).toEqual([]);
}

export { expect };
