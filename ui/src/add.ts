import { core } from './core.ts';
import type { Desk } from './desk.ts';
import { ask, type Choice } from './dialog.ts';
import { type Child, el, fill } from './dom.ts';
import { check, choice, field, text } from './fields.ts';
import { networks } from './model.ts';

/** The part of a form that differs from kind to kind. `says` gives what is wrong as a text. */
type Form = {
  readonly body: readonly Child[];
  readonly says: () => Record<string, unknown> | string;
};

function words(typed: string): string[] {
  return typed.split(/[\s,]+/).filter((word) => word !== '');
}

function office(): Form {
  const [server, user, where, domains] = [text(), text(), text(), text()];
  const some = field('Networks', where);
  const carries = choice(
    'Carries',
    [
      ['some', 'Only some networks'],
      ['all', 'Everything'],
    ],
    'some',
    () => {
      some.hidden = carries.value === 'all';
    },
  );
  const old = check('Allow weak ciphers');
  const plain = check('Send the password unprotected');
  return {
    body: [
      el('div', { class: 'pair' }, field('Server', server), field('User name', user)),
      field('Carries', carries),
      some,
      field('Domains', domains),
      el('div', {}, old.element, plain.element),
    ],
    says: () => {
      const inside = carries.value === 'all' ? ['0.0.0.0/0'] : networks(where.value);
      if (server.value.trim() === '') {
        return 'Server is missing';
      }
      if (user.value.trim() === '') {
        return 'User name is missing';
      }
      return inside === undefined
        ? 'A network looks like 10.20.0.0/16'
        : {
            server: server.value.trim(),
            user: user.value.trim(),
            networks: inside,
            domains: words(domains.value),
            old_ciphers: old.isOn(),
            plain_password: plain.isOn(),
          };
    },
  };
}

function fortigate(): Form {
  const [server, user, realm, domains] = [text(), text(), text(), text()];
  const who = field('User name', user);
  const browser = check('Sign in with the browser', () => {
    who.hidden = browser.isOn();
  });
  return {
    body: [
      field('Server', server),
      browser.element,
      who,
      field('Realm', realm),
      field('Domains', domains),
    ],
    says: () => {
      if (server.value.trim() === '') {
        return 'Server is missing';
      }
      if (!browser.isOn() && user.value.trim() === '') {
        return 'User name is missing';
      }
      return {
        server: server.value.trim(),
        user: browser.isOn() ? '' : user.value.trim(),
        realm: realm.value.trim() || null,
        browser: browser.isOn(),
        domains: words(domains.value),
      };
    },
  };
}

const kinds: Record<string, { readonly name: string; readonly form: () => Form }> = {
  l2tp: { name: 'L2TP over IPsec', form: office },
  fortigate: { name: 'FortiGate', form: fortigate },
};

async function add(desk: Desk, kind: string, title: string, form: Form): Promise<void> {
  const name = text();
  const wrong = el('p', { class: 'trouble', with: { role: 'alert' } });
  const say = (what: string): undefined => {
    fill(wrong, what);
    // In a small window it is below what can be seen.
    wrong.scrollIntoView({ block: 'nearest' });
  };
  const made = await ask({
    title,
    action: 'Add',
    body: [field('Name', name), ...form.body, wrong],
    accept: async () => {
      const says = name.value.trim() === '' ? 'Name is missing' : form.says();
      if (typeof says === 'string') {
        return say(says);
      }
      try {
        await core.add({ kind, name: name.value.trim(), says });
        return name.value.trim();
      } catch (error) {
        return say(error instanceof Error ? error.message : String(error));
      }
    },
  });
  if (made !== undefined) {
    await desk.act(() => Promise.resolve());
    desk.open({ name: made });
  }
}

/** What can be added without a file. Only what this program can speak is there. */
export function adding(desk: Desk): readonly Choice[] {
  return desk.kinds().flatMap((kind) => {
    const known = kinds[kind];
    return known
      ? [{ name: known.name, choose: () => void add(desk, kind, known.name, known.form()) }]
      : [];
  });
}
