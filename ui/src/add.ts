import { core, type Form as Filled } from './core.ts';
import type { Desk } from './desk.ts';
import { ask, type Choice } from './dialog.ts';
import { type Child, el, fill } from './dom.ts';
import { check, choice, field, text } from './fields.ts';
import { networks, sentence } from './model.ts';

/** What was said before, when a form changes something. */
type Said = Readonly<Record<string, unknown>>;

/** The part of a form that differs from kind to kind. `says` gives what is wrong as a text. */
type Form = {
  readonly body: readonly Child[];
  readonly says: () => Record<string, unknown> | string;
};

function words(typed: string): string[] {
  return typed.split(/[\s,]+/).filter((word) => word !== '');
}

/** A text of before, or a list of them. */
function before(said: Said, name: string): string {
  const value = said[name];
  return Array.isArray(value) ? value.join(', ') : typeof value === 'string' ? value : '';
}

const domain = /^([a-z\d_][a-z\d_-]*\.)*[a-z\d_][a-z\d_-]*\.?$/i;

/** What both kinds ask first. */
function basics(typed: { server: string; user: string; domains: string }): string | undefined {
  if (typed.server === '') {
    return 'Server is missing';
  }
  if (typed.user === '') {
    return 'User name is missing';
  }
  return words(typed.domains).every((word) => domain.test(word))
    ? undefined
    : 'A domain looks like office.example';
}

function office(said: Said): Form {
  const input = (name: string): HTMLInputElement => text({ value: before(said, name) });
  const [server, user, domains] = [input('server'), input('user'), input('domains')];
  const isAll = before(said, 'networks') === '0.0.0.0/0';
  const where = text({ value: isAll ? '' : before(said, 'networks') });
  const some = field('Networks', where);
  const show = (): void => {
    some.hidden = carries.value === 'all';
  };
  const carries = choice(
    'Carries',
    [
      ['some', 'Only some networks'],
      ['all', 'Everything'],
    ],
    isAll ? 'all' : 'some',
    show,
  );
  show();
  const old = check('Allow weak encryption', said['old_ciphers'] === true);
  const plain = check('Allow a server that cannot prove itself', said['plain_password'] === true);
  return {
    body: [
      el('div', { class: 'pair' }, field('Server', server), field('User name', user)),
      field('Carries', carries),
      some,
      field('Domains', domains),
      el('div', {}, old.element, plain.element),
    ],
    says: () => {
      const typed = {
        server: server.value.trim(),
        user: user.value.trim(),
        domains: domains.value,
      };
      const inside = carries.value === 'all' ? ['0.0.0.0/0'] : networks(where.value);
      const wrong =
        basics(typed) ?? (inside === undefined ? 'A network looks like 10.20.0.0/16' : undefined);
      return (
        wrong ?? {
          ...typed,
          networks: inside,
          domains: words(domains.value),
          old_ciphers: old.isOn(),
          plain_password: plain.isOn(),
          ...('local_name' in said ? { local_name: said['local_name'] } : {}),
        }
      );
    },
  };
}

function fortigate(said: Said): Form {
  const input = (name: string): HTMLInputElement => text({ value: before(said, name) });
  const [server, user, realm] = [input('server'), input('user'), input('realm')];
  const domains = input('domains');
  const who = field('User name', user);
  const show = (): void => {
    who.hidden = browser.isOn();
  };
  const browser = check('Sign in with the browser', said['browser'] === true, show);
  show();
  return {
    body: [
      field('Server', server),
      browser.element,
      who,
      field('Realm', realm),
      field('Domains', domains),
    ],
    says: () => {
      const typed = {
        server: server.value.trim(),
        user: user.value.trim(),
        domains: domains.value,
      };
      return (
        basics({ ...typed, user: browser.isOn() ? '-' : typed.user }) ?? {
          server: typed.server,
          user: browser.isOn() ? '' : typed.user,
          realm: realm.value.trim() || null,
          browser: browser.isOn(),
          domains: words(domains.value),
        }
      );
    },
  };
}

const kinds: Record<string, { readonly name: string; readonly form: (said: Said) => Form }> = {
  l2tp: { name: 'L2TP over IPsec', form: office },
  fortigate: { name: 'FortiGate', form: fortigate },
};

const secrets = [
  ['shared-secret', 'Shared secret'],
  ['password', 'Password'],
] as const;

/** Only that something is kept, and never what. */
function keeps(kept: readonly string[]): HTMLElement | undefined {
  const rows = secrets.filter(([purpose]) => kept.includes(purpose));
  return rows.length === 0
    ? undefined
    : el(
        'dl',
        { class: 'facts kept' },
        ...rows.flatMap(([, name]) => [el('dt', {}, name), el('dd', {}, 'Kept')]),
      );
}

/** The form for a new VPN, or for one that is there. That one is off when `isOn` is not true. */
async function open(desk: Desk, kind: string, filled?: Filled, isOn = false): Promise<void> {
  const known = kinds[kind];
  if (!known) {
    return;
  }
  const name = text({ value: filled?.name ?? '' });
  const form = known.form(filled?.says ?? {});
  const wrong = el('p', { class: 'trouble', with: { role: 'alert' } });
  const say = (what: string): undefined => {
    fill(wrong, sentence(what));
    // In a small window it is below what can be seen.
    wrong.scrollIntoView({ block: 'nearest' });
  };
  const made = await ask({
    title: filled ? `Change ${filled.name}` : known.name,
    action: filled === undefined ? 'Add' : isOn ? 'Switch off and save' : 'Save',
    body: [
      filled ? undefined : field('Name', name),
      ...form.body,
      filled ? keeps(filled.kept) : undefined,
      wrong,
    ],
    accept: async () => {
      const called = name.value.trim();
      const says = called === '' ? 'Name is missing' : form.says();
      if (typeof says === 'string') {
        return say(says);
      }
      const input = { kind, name: called, says };
      try {
        if (isOn) {
          await core.turnOff(called);
        }
        await (filled ? core.change({ ...input, group: filled.group }) : core.add(input));
        return called;
      } catch (error) {
        return say(error instanceof Error ? error.message : String(error));
      }
    },
  });
  if (made !== undefined) {
    await desk.act(() => Promise.resolve());
    desk.present(made);
  }
}

/** What can be added without a file. Only what this program can speak is there. */
export function adding(desk: Desk): readonly Choice[] {
  return desk.kinds().flatMap((kind) => {
    const known = kinds[kind];
    return known ? [{ name: known.name, choose: () => void open(desk, kind) }] : [];
  });
}

/** Whether there is a form for a VPN. One from a file is changed in its file. */
export function canChange(desk: Desk, kind: string | undefined): boolean {
  return kind !== undefined && kind in kinds && desk.changes().includes(kind);
}

export async function change(desk: Desk, name: string, isOn: boolean): Promise<void> {
  let filled: Filled | undefined;
  await desk.act(async () => {
    filled = await core.form(name);
  });
  if (filled) {
    await open(desk, filled.kind, filled, isOn);
  }
}
