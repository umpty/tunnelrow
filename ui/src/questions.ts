import { type Asked, core, type Line, type Question, type Reply } from './core.ts';
import { type Desk, named } from './desk.ts';
import { ask } from './dialog.ts';
import { button, el } from './dom.ts';
import { field, text } from './fields.ts';
import { sentence } from './model.ts';

const MOST = 8;

const purposes = {
  user: 'User name',
  password: 'Password',
  'shared-secret': 'Shared secret',
  passphrase: 'Passphrase of the key',
} as const;

function secret(): HTMLInputElement {
  const input = text();
  input.type = 'password';
  input.required = true;
  return input;
}

/** The question that is open, and how it is closed when nobody asks it any more. */
let open: { readonly number: number; readonly over: AbortController } | undefined;

export function forget(asked: readonly number[]): void {
  if (open && !asked.includes(open.number)) {
    open.over.abort();
  }
}

/** What the user answers. `undefined` leaves the question standing. */
function dialog(name: string, question: Question, over: AbortSignal): Promise<Reply | undefined> {
  if ('text' in question) {
    const { purpose, user, reason } = question.text;
    const input = purpose === 'user' ? text() : secret();
    input.required = true;
    const keep = el('input', { with: { type: 'checkbox' } });
    return ask({
      over,
      // A password comes after the shared secret.
      title: purpose === 'shared-secret' ? `Shared secret of ${name}` : `Sign in to ${name}`,
      action: purpose === 'shared-secret' ? 'Next' : 'Sign in',
      body: [
        reason === undefined ? undefined : el('p', { class: 'told' }, sentence(reason)),
        user === null ? undefined : el('p', {}, user),
        field(purposes[purpose], input),
        el('label', { class: 'check' }, keep, 'Keep it on this computer'),
      ],
      accept: () => ({ text: { text: input.value, keep: keep.checked } }),
    });
  }
  if ('code' in question) {
    const input = text();
    input.required = true;
    input.autocomplete = 'one-time-code';
    return ask({
      over,
      title: `Sign in to ${name}`,
      action: 'Sign in',
      body: [el('p', { class: 'told' }, question.code.text), field('Code', input)],
      accept: () => ({ text: { text: input.value.trim(), keep: false } }),
    });
  }
  if ('certificate' in question) {
    const { fingerprint, subject, issuer, problem } = question.certificate;
    return ask({
      over,
      title: `Is this the server of ${name}?`,
      action: 'Trust it',
      kind: 'danger',
      body: [
        el('p', { class: 'told' }, problem),
        el(
          'dl',
          { class: 'facts' },
          el('dt', {}, 'Name'),
          el('dd', { class: 'told' }, subject),
          el('dt', {}, 'Signed by'),
          el('dd', { class: 'told' }, issuer),
          el('dt', {}, 'SHA-256'),
          el('dd', { class: 'number told' }, fingerprint.match(/.{1,4}/g)?.join(' ')),
        ),
      ],
      accept: () => ({ trust: {} }),
    });
  }
  if ('change' in question) {
    const {
      domains,
      wants,
      wants_in_all: wantsInAll,
      networks,
      in_all: inAll,
      gone,
      names,
    } = question.change;
    const list = (all: readonly string[], count = all.length): string => {
      const first = all.slice(0, MOST);
      const more = count > first.length ? ` and ${count - first.length} more, ${count} in all` : '';
      return first.join(', ') + more;
    };
    const row = (what: string, isAsked: boolean, value: string): HTMLElement[] =>
      isAsked ? [el('dt', {}, what), el('dd', { class: 'told' }, value)] : [];
    return ask({
      over,
      title: `The server of ${name} wants a change`,
      action: 'Allow',
      kind: 'danger',
      body: [
        el(
          'dl',
          { class: 'facts' },
          ...row('Look up all names under', domains.length > 0, list(domains)),
          ...row('Takes from another VPN', wants.length > 0, list(wants, wantsInAll)),
          ...row('Goes directly', networks.length > 0, list(networks, inAll)),
          ...row('No longer looks up names under', gone.length > 0, list(gone)),
          ...row('Names', names, 'Looked up in the open'),
        ),
      ],
      accept: () => ({ agree: {} }),
    });
  }
  return ask({
    over,
    title: `Sign in to ${name}`,
    action: 'Open the browser',
    body: [el('p', { class: 'told' }, new URL(question.browser.address).host)],
    accept: () => ({ opened: {} }),
  });
}

export async function answer(desk: Desk, { name, number, question }: Asked): Promise<void> {
  const over = new AbortController();
  open = { number, over };
  const reply = await dialog(name, question, over.signal);
  open = undefined;
  if (reply === undefined) {
    return;
  }
  await desk.act(async () => {
    if ('opened' in reply) {
      await core.browse(name, number);
    }
    await core.answer({ name, number, answer: reply });
  });
}

/** What a VPN waits for, or how to start it again after it ended. */
export function waiting(desk: Desk, line: Line): HTMLElement | undefined {
  const { asked } = line;
  if (asked) {
    const isChange = 'change' in asked.question;
    return el(
      'div',
      { class: 'waiting' },
      named(
        button(isChange ? 'Look at the change' : 'Sign in', () => void answer(desk, asked), {
          kind: 'primary',
        }),
        'sign in',
      ),
      button(
        isChange ? 'Not now' : 'Cancel',
        () =>
          void desk.act(() =>
            core.answer({ name: asked.name, number: asked.number, answer: { cancel: {} } }),
          ),
      ),
    );
  }
  return line.condition === 'ended'
    ? el(
        'div',
        { class: 'waiting' },
        named(
          button('Connect again', () => void desk.act(() => core.turnOn(line.name))),
          'again',
        ),
      )
    : undefined;
}
