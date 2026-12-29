import { canChange, change } from './add.ts';
import { core, type Line } from './core.ts';
import { arrange, type Desk, named } from './desk.ts';
import { ask, under } from './dialog.ts';
import { button, el, fill, icon } from './dom.ts';
import { choice, field, text } from './fields.ts';
import {
  amount,
  carries,
  condition,
  guard,
  guards,
  hosts,
  isBroken,
  moved,
  sentence,
  speed,
  warnings,
  withChain,
  withGuard,
  withHops,
  withoutChain,
} from './model.ts';
import { waiting } from './questions.ts';
import { addRule } from './rules.ts';

const mostHops = 4;

export type Detail = {
  readonly element: HTMLElement;
  /** Shows new numbers without making the page again, so that an open menu stays open. */
  readonly update: (line: Line) => void;
};

async function remove(desk: Desk, line: Line): Promise<void> {
  const isOn = line.condition !== 'off';
  const sure = await ask({
    title: `Remove ${line.name}?`,
    body: [],
    action: isOn ? 'Switch off and remove' : 'Remove',
    kind: 'danger',
    accept: () => true,
  });
  if (!sure) {
    return;
  }
  if (isOn) {
    await desk.act(() => core.turnOff(line.name));
  }
  if (line.hops.length > 0) {
    await arrange(desk, (settings) => withoutChain(settings, line.name));
  } else {
    await desk.act(() => core.remove(line.name));
  }
}

function head(desk: Desk, line: Line, now: HTMLElement): HTMLElement {
  const isOn = line.condition !== 'off';
  const flip = named(
    el('button', {
      class: 'switch',
      with: {
        type: 'button',
        role: 'switch',
        'aria-checked': String(isOn),
        'aria-label': line.name,
      },
      on: {
        click: () => void desk.act(() => (isOn ? core.turnOff(line.name) : core.turnOn(line.name))),
      },
    }),
    'switch',
  );
  const more = named(
    button(
      `More about ${line.name}`,
      () =>
        under(more, [
          ...(canChange(desk, line.kind)
            ? [{ name: 'Change', choose: () => void change(desk, line.name, isOn) }]
            : []),
          { name: 'Remove', choose: () => void remove(desk, line) },
        ]),
      { icon: 'more', isBare: true, kind: 'plain' },
    ),
    'more',
  );
  return el(
    'header',
    { class: 'head' },
    el(
      'div',
      {},
      el('h1', {}, line.name),
      now,
      ...warnings(line).map((what) =>
        el('p', { class: 'state warned', with: { role: 'note' } }, what),
      ),
    ),
    el('span', { class: 'gap' }),
    more,
    flip,
  );
}

/** Asks for a name and makes a chain of one VPN and the one that comes after it. */
async function begin(desk: Desk, first: string, second: string): Promise<void> {
  const name = text();
  const wrong = el('p', { class: 'trouble', with: { role: 'alert' } });
  const made = await ask({
    title: `${first}, then ${second}`,
    action: 'Make chain',
    body: [field('Name', name), wrong],
    accept: () => {
      if (name.value.trim() === '') {
        fill(wrong, 'Give it a name');
        return undefined;
      }
      return name.value.trim();
    },
  });
  if (made !== undefined) {
    await arrange(desk, (settings) => withChain(settings, made, [first, second]));
    if (desk.status()?.lines.some((line) => line.name === made)) {
      desk.open({ name: made });
    }
  }
}

/** The way from this machine to the internet, with a place to put another VPN in. */
function path(desk: Desk, line: Line): HTMLElement {
  const isChain = line.hops.length > 0;
  const names = isChain ? line.hops.map((hop) => hop.name) : [line.name];
  const put = (hops: readonly string[]): void =>
    void arrange(desk, (settings) => withHops(settings, line.name, hops));
  const free = (desk.status()?.lines ?? [])
    .filter((other) => other.hops.length === 0 && !names.includes(other.name))
    .map((other) => other.name);
  const steps = names.map((name, at) => {
    const now = isChain ? line.hops[at]?.condition : line.condition;
    const kind = now === 'on' ? 'on' : now !== undefined && isBroken(now) ? 'lost' : '';
    if (!isChain) {
      return el('li', { class: `step ${kind}` }, el('span', { class: 'node' }, name));
    }
    const node = named(
      el(
        'button',
        {
          class: 'node',
          with: { type: 'button', 'aria-haspopup': 'menu' },
          on: {
            click: () =>
              under(node, [
                { name: 'Earlier', isOff: at === 0, choose: () => put(moved(names, at, at - 1)) },
                {
                  name: 'Later',
                  isOff: at === names.length - 1,
                  choose: () => put(moved(names, at, at + 1)),
                },
                { name: `Open ${name}`, choose: () => desk.open({ name }) },
                {
                  name: 'Take out',
                  isOff: names.length < 3,
                  choose: () => put(names.filter((other) => other !== name)),
                },
              ]),
          },
        },
        name,
        icon('down'),
      ),
      `hop ${name}`,
    );
    return el('li', { class: `step ${kind}` }, node);
  });
  const add = named(
    button(
      'Add a VPN to the path',
      () =>
        under(
          add,
          free.map((name) => ({
            name,
            choose: () => (isChain ? put([...names, name]) : void begin(desk, line.name, name)),
          })),
        ),
      { icon: 'add', isBare: true, isOff: free.length === 0 || names.length >= mostHops },
    ),
    'add hop',
  );
  const machine = navigator.platform.startsWith('Mac') ? 'This Mac' : 'This computer';
  return el(
    'ol',
    { class: 'path', with: { 'aria-label': 'Path' } },
    el('li', { class: 'step end' }, el('span', { class: 'node' }, machine)),
    ...steps,
    el('li', { class: 'step' }, add),
    el('li', { class: 'step end' }, el('span', { class: 'node' }, 'Internet')),
  );
}

/** Nobody asks its DNS servers, because it does not say for which names. */
function unasked(desk: Desk, line: Line): HTMLElement {
  const missing = `Names inside ${line.name} are not found`;
  return canChange(desk, line.kind)
    ? el(
        'div',
        { class: 'remark' },
        el('p', { class: 'muted' }, missing),
        named(
          button('Add its domain', () => void change(desk, line.name, true)),
          'domain',
        ),
      )
    : el('p', { class: 'muted' }, `${missing}. Its file has to name its domain`);
}

function fact(name: string, value: HTMLElement): readonly [HTMLElement, HTMLElement] {
  return [el('dt', {}, name), el('dd', {}, value)];
}

function carried(desk: Desk, line: Line): HTMLElement {
  const settings = desk.kept()?.settings;
  const list = settings ? carries(line, settings) : [];
  return el(
    'div',
    {},
    el(
      'ul',
      { class: 'carries' },
      ...list.map(({ place, text: what }) =>
        el(
          'li',
          {},
          place === undefined
            ? what
            : named(
                button(`Rule ${place}`, () => desk.open('rules'), { kind: 'plain' }),
                `rule ${place}`,
              ),
          place === undefined ? undefined : el('span', { class: 'networks' }, what),
        ),
      ),
    ),
    named(
      button('Add rule', () => void addRule(desk, line.name), { icon: 'add' }),
      'add rule',
    ),
  );
}

/** Exit addresses that somebody asked for, until the VPN is another one or goes off. */
const exits = new Map<string, string>();

export function detail(desk: Desk, line: Line): Detail {
  const now = el('p', { class: 'state', with: { role: 'status' } });
  const [inside, outside] = [el('span', { class: 'number' }), el('span', { class: 'number' })];
  let before: { readonly line: Line; readonly at: number } | undefined;
  const update = (next: Line): void => {
    const at = performance.now();
    const seconds = before ? (at - before.at) / 1000 : 0;
    const say = (key: 'received' | 'sent'): string => {
      const rate = before ? speed(before.line[key], next[key], seconds) : '';
      return rate === '' ? amount(next[key]) : `${amount(next[key])}, ${rate}`;
    };
    const kind = next.condition === 'on' ? 'on' : isBroken(next.condition) ? 'lost' : '';
    now.className = `state ${kind}`;
    if (now.textContent !== condition(next)) {
      fill(now, condition(next));
    }
    fill(inside, say('received'));
    fill(outside, say('sent'));
    before = { line: next, at };
  };
  update(line);
  if (line.condition !== 'on') {
    exits.delete(line.name);
  }
  const known = exits.get(line.name);
  const look = named(
    button(
      'Ask',
      () =>
        void desk.act(async () => {
          exits.set(line.name, (await core.exit(line.name)).address);
        }),
      { isOff: line.condition !== 'on' },
    ),
    'exit',
  );
  const isOn = line.condition !== 'off';
  const drops = named(
    choice(
      'When it drops',
      guards,
      line.guard,
      (chosen) =>
        void arrange(desk, (settings) =>
          withGuard(settings, line.name, guard(chosen) ?? 'while-on'),
        ),
    ),
    'drops',
  );
  const element = el(
    'div',
    { class: 'detail' },
    head(desk, line, now),
    // One that works is never red.
    line.problem === undefined
      ? undefined
      : el('p', { class: line.condition === 'on' ? 'muted' : 'trouble' }, sentence(line.problem)),
    line.unasked ? unasked(desk, line) : undefined,
    line.open
      ? el(
          'p',
          { class: 'state lost', with: { role: 'note' } },
          'Traffic still goes around this VPN',
        )
      : undefined,
    waiting(desk, line),
    path(desk, line),
    el(
      'dl',
      { class: 'facts' },
      ...fact('Exit address', known === undefined ? look : el('span', { class: 'number' }, known)),
      ...(isOn ? [...fact('In', inside), ...fact('Out', outside)] : []),
      ...fact('DNS', el('span', { class: 'number' }, line.dns.join(', ') || 'None')),
      ...(line.servers.length > 0
        ? fact('Server', el('span', { class: 'number' }, hosts(line.servers)))
        : []),
      ...(line.proved === undefined
        ? []
        : fact('Calls itself', el('span', { class: 'told' }, line.proved))),
    ),
    el(
      'dl',
      { class: 'facts' },
      ...fact('Carries', carried(desk, line)),
      ...fact('When it drops', drops),
    ),
  );
  return { element, update };
}
