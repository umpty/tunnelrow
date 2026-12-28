import { core, type Rule, type Settings } from './core.ts';
import { arrange, type Desk, named } from './desk.ts';
import { ask } from './dialog.ts';
import { button, el, fill } from './dom.ts';
import { choice, field, text } from './fields.ts';
import {
  guard,
  moved,
  networks,
  type Option,
  ruleGuards,
  target,
  targets,
  value,
  where,
  withRule,
} from './model.ts';

function row(
  desk: Desk,
  rule: Rule,
  at: number,
  count: number,
  options: readonly Option[],
): HTMLElement {
  const put = (next: Rule): void =>
    void arrange(desk, (settings) => ({
      ...settings,
      rules: settings.rules.map((other, place) => (place === at ? next : other)),
    }));
  const move = (to: number): void =>
    void arrange(desk, (settings) => ({ ...settings, rules: moved(settings.rules, at, to) }));
  const place = at + 1;
  const isThrough = typeof rule.to !== 'string';
  return el(
    'li',
    { class: 'rule' },
    el('span', { class: 'place' }, String(place)),
    el('span', { class: 'networks' }, rule.what.networks.join(', ')),
    named(
      choice(`Rule ${place} goes`, options, value(rule.to), (chosen) =>
        put({ ...rule, to: target(chosen) ?? 'direct' }),
      ),
      `to ${place}`,
    ),
    isThrough
      ? named(
          choice(`Rule ${place} without its VPN`, ruleGuards, rule.guard ?? '-vpn', (chosen) =>
            put({ ...rule, guard: guard(chosen) }),
          ),
          `guard ${place}`,
        )
      : el('span'),
    el(
      'div',
      { class: 'tools' },
      named(
        button(`Move rule ${place} up`, () => move(at - 1), {
          icon: 'up',
          isBare: true,
          kind: 'plain',
          isOff: at === 0,
        }),
        `up ${place}`,
      ),
      named(
        button(`Move rule ${place} down`, () => move(at + 1), {
          icon: 'down',
          isBare: true,
          kind: 'plain',
          isOff: at === count - 1,
        }),
        `down ${place}`,
      ),
      named(
        button(
          `Remove rule ${place}`,
          () =>
            void arrange(desk, (settings) => ({
              ...settings,
              rules: settings.rules.filter((_, other) => other !== at),
            })),
          { icon: 'remove', isBare: true, kind: 'plain' },
        ),
        `remove ${place}`,
      ),
    ),
  );
}

/** Asks for a new rule. With a name it goes through that VPN. */
export async function addRule(desk: Desk, name?: string): Promise<void> {
  const options = targets(desk.status()?.lines ?? []);
  const where = text({ hint: '10.9.0.0/16, 192.0.2.7' });
  const to = choice('Goes', options, name ?? options[0]?.[0] ?? '-direct');
  const wrong = el('p', { class: 'trouble', with: { role: 'alert' } });
  const made = await ask({
    title: name === undefined ? 'New rule' : `New rule for ${name}`,
    action: 'Add',
    body: [
      field('Addresses or networks', where),
      name === undefined ? field('Goes', to) : undefined,
      wrong,
    ],
    accept: (): Rule | undefined => {
      const list = networks(where.value);
      if (!list) {
        fill(wrong, 'Write addresses such as 10.9.0.0/16');
        return undefined;
      }
      return { what: { networks: [...list] }, to: target(to.value) ?? 'direct', guard: null };
    },
  });
  if (made) {
    await arrange(desk, (settings) => withRule(settings, made));
  }
}

/** Kept between two looks, because the page is made again with every change. */
const probe = { address: '', answer: '' };

function which(desk: Desk): HTMLElement {
  const input = named(text({ value: probe.address, hint: '192.0.2.7' }), 'which');
  const answer = el('output', {}, probe.answer);
  return el(
    'form',
    {
      class: 'which',
      on: {
        submit: (event) => {
          event.preventDefault();
          probe.address = input.value.trim();
          void desk.act(async () => {
            probe.answer = '';
            probe.answer = where(await core.which(probe.address));
          });
        },
      },
    },
    field('Where does this address go?', input),
    el('button', { class: 'button', with: { type: 'submit', 'data-name': 'look' } }, 'Look'),
    answer,
  );
}

export function rules(desk: Desk): HTMLElement {
  const settings = desk.kept()?.settings;
  if (!settings) {
    return el('div', { class: 'detail' });
  }
  const options = targets(desk.status()?.lines ?? []);
  const { otherwise } = settings;
  const isThrough = otherwise.target === null || typeof otherwise.target !== 'string';
  const put = (next: Settings['otherwise']): void =>
    void arrange(desk, (before) => ({ ...before, otherwise: next }));
  return el(
    'div',
    { class: 'detail' },
    el('header', { class: 'head' }, el('h1', {}, 'Rules')),
    which(desk),
    el(
      'section',
      { class: 'section' },
      el(
        'div',
        { class: 'section-head' },
        el('h2', {}, 'First match counts'),
        el('span', { class: 'gap' }),
        named(
          button('New rule', () => void addRule(desk), { icon: 'add' }),
          'new rule',
        ),
      ),
      el(
        'ol',
        { class: 'list' },
        ...settings.rules.map((rule, at) => row(desk, rule, at, settings.rules.length, options)),
        el(
          'li',
          { class: 'rule' },
          el('span', { class: 'place' }),
          el('span', { class: 'name' }, 'Everything else'),
          named(
            choice(
              'Everything else goes',
              [['-own', 'Where each VPN says'], ...options],
              value(otherwise.target),
              (chosen) => put({ ...otherwise, target: target(chosen) }),
            ),
            'rest',
          ),
          isThrough
            ? named(
                choice(
                  'Everything else without its VPN',
                  ruleGuards,
                  otherwise.guard ?? '-vpn',
                  (chosen) => put({ ...otherwise, guard: guard(chosen) }),
                ),
                'rest guard',
              )
            : el('span'),
          el('div', { class: 'tools' }),
        ),
      ),
    ),
  );
}
