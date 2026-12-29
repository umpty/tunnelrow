import { button, type Child, el } from './dom.ts';

type Dialog<T> = {
  readonly title: string;
  readonly body: readonly Child[];
  /** What the main button does. `undefined` keeps the dialog open. */
  readonly accept: () => T | undefined | Promise<T | undefined>;
  readonly action: string;
  readonly kind?: 'primary' | 'danger';
  /** There is nothing to decide. */
  readonly isNews?: boolean;
  /** Closes it when it is about something that is over. */
  readonly over?: AbortSignal;
};

/** Asks something. `undefined` is the answer when somebody closes it. */
export function ask<T>({
  title,
  body,
  accept,
  action,
  kind,
  isNews,
  over,
}: Dialog<T>): Promise<T | undefined> {
  return new Promise((resolve) => {
    let answer: T | undefined;
    const before = document.activeElement;
    const send = el(
      'button',
      { class: `button ${kind ?? 'primary'}`, with: { type: 'submit' } },
      action,
    );
    const cancel = button('Cancel', () => dialog.close());
    const finish = async (): Promise<void> => {
      // What was sent cannot be taken back, so nothing can be cancelled until there is an answer.
      send.disabled = true;
      cancel.disabled = true;
      const accepted = await accept();
      send.disabled = false;
      cancel.disabled = false;
      if (accepted !== undefined && dialog.open) {
        answer = accepted;
        dialog.close();
      }
    };
    const form = el(
      'form',
      {
        with: { method: 'dialog' },
        on: {
          submit: (event) => {
            event.preventDefault();
            void finish();
          },
        },
      },
      el('h2', { with: { id: 'dialog-title' } }, title),
      el('div', { class: 'dialog-body' }, ...body),
      el('div', { class: 'actions' }, isNews ? undefined : cancel, send),
    );
    const dialog = el(
      'dialog',
      {
        with: { 'aria-labelledby': 'dialog-title' },
        on: {
          cancel: (event) => {
            if (send.disabled) {
              event.preventDefault();
            }
          },
          close: () => {
            dialog.remove();
            if (before instanceof HTMLElement) {
              // The page can be another one by now, with the same parts.
              const again = [...document.querySelectorAll<HTMLElement>('[data-name]')].find(
                (one) => one.dataset['name'] === before.dataset['name'],
              );
              (before.isConnected ? before : again)?.focus();
            }
            resolve(answer);
          },
        },
      },
      form,
    );
    over?.addEventListener('abort', () => dialog.close());
    document.body.append(dialog);
    dialog.showModal();
    const first = form.querySelector('input, textarea, select');
    const safe = kind === 'danger' ? cancel : send;
    (first instanceof HTMLElement ? first : safe).focus();
  });
}

/** Tells something and waits until it was read. */
export async function tell(title: string, ...body: readonly Child[]): Promise<void> {
  await ask({ title, body, action: 'OK', isNews: true, accept: () => true });
}

export type Choice = {
  readonly name: string;
  readonly isOff?: boolean;
  readonly choose: () => void;
};

/** A menu at the pointer or under a button. */
function menu(at: { readonly x: number; readonly y: number }, choices: readonly Choice[]): void {
  const before = document.activeElement;
  const items = choices.map((choice) =>
    el(
      'button',
      {
        class: 'menu-item',
        with: { type: 'button', role: 'menuitem', disabled: choice.isOff === true },
        on: {
          click: () => {
            close();
            choice.choose();
          },
        },
      },
      el('span', {}, choice.name),
    ),
  );
  const move = (step: number): void => {
    const open = items.filter((item) => !item.disabled);
    const now = open.findIndex((item) => item.matches(':focus'));
    open.at((now + step + open.length) % open.length)?.focus();
  };
  const close = (): void => {
    removeEventListener('pointerdown', outside, true);
    removeEventListener('blur', close);
    list.remove();
    if (before instanceof HTMLElement) {
      before.focus({ preventScroll: true });
    }
  };
  // The one of the browser would close with the button of the mouse that opened it.
  const outside = (event: PointerEvent): void => {
    if (!(event.target instanceof Node && list.contains(event.target))) {
      close();
    }
  };
  const list = el(
    'div',
    {
      class: 'menu',
      with: { role: 'menu', popover: 'manual' },
      on: {
        keydown: (event) => {
          event.stopPropagation();
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            move(event.key === 'ArrowDown' ? 1 : -1);
          } else if (event.key === 'Escape' || event.key === 'Tab') {
            event.preventDefault();
            close();
          }
        },
        contextmenu: (event) => event.preventDefault(),
      },
    },
    ...items,
  );
  addEventListener('pointerdown', outside, true);
  addEventListener('blur', close);
  document.body.append(list);
  list.showPopover();
  const { width, height } = list.getBoundingClientRect();
  list.style.left = `${Math.max(0, Math.min(at.x, innerWidth - width))}px`;
  list.style.top = `${Math.max(0, Math.min(at.y, innerHeight - height))}px`;
  items.find((item) => !item.disabled)?.focus();
}

export function under(element: Element, choices: readonly Choice[]): void {
  const { left, bottom } = element.getBoundingClientRect();
  menu({ x: left, y: bottom }, choices);
}
