import { adding } from './add.ts';
import { type Desk, isSame, named, type Page } from './desk.ts';
import { under } from './dialog.ts';
import { button, el } from './dom.ts';
import { groups, isBroken, state } from './model.ts';

function item(
  desk: Desk,
  page: Page,
  now: Page,
  text: string,
  note: string,
  kind = '',
): HTMLElement {
  const isHere = isSame(page, now);
  return el(
    'li',
    {},
    named(
      el(
        'button',
        {
          class: 'item',
          with: { type: 'button', 'aria-current': isHere ? 'page' : undefined },
          on: { click: () => desk.open(page) },
        },
        el('span', { class: 'name' }, text),
        el('span', { class: `state ${kind}` }, note),
      ),
      `item ${text}`,
    ),
  );
}

/** Everything there is: chains, the VPNs of each service, and the rules. */
export function side(desk: Desk, now: Page): HTMLElement {
  const lines = desk.status()?.lines ?? [];
  const count = desk.kept()?.settings.rules.length ?? 0;
  const take = named(
    button('Add VPN', () => under(take, [{ name: 'File', choose: desk.bring }, ...adding(desk)]), {
      icon: 'add',
      isOff: !desk.status(),
    }),
    'add',
  );
  return el(
    'div',
    { class: 'side' },
    ...groups(lines).map((group) =>
      el(
        'section',
        {},
        el('h2', {}, group.name),
        el(
          'ul',
          {},
          ...group.lines.map((line) => {
            const { condition, name } = line;
            const note = condition === 'off' ? '' : state(condition);
            const kind = condition === 'on' ? 'on' : isBroken(condition) ? 'lost' : '';
            return item(desk, { name }, now, name, note, kind);
          }),
        ),
      ),
    ),
    lines.length > 0
      ? el('ul', { class: 'rules-item' }, item(desk, 'rules', now, 'Rules', String(count)))
      : undefined,
    el('div', { class: 'side-end' }, take),
  );
}
