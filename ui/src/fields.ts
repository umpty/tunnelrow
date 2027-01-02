import { el } from './dom.ts';
import type { Option } from './model.ts';

export function choice(
  name: string,
  options: readonly Option[],
  chosen: string,
  change: (value: string) => void = () => undefined,
): HTMLSelectElement {
  const select = el(
    'select',
    { with: { 'aria-label': name }, on: { change: () => change(select.value) } },
    ...options.map(([value, text]) => el('option', { with: { value } }, text)),
  );
  select.value = chosen;
  return select;
}

export function field(name: string, input: HTMLElement): HTMLLabelElement {
  return el('label', { class: 'field' }, el('span', {}, name), input);
}

export function text(
  options: { readonly value?: string; readonly hint?: string } = {},
): HTMLInputElement {
  return el('input', {
    with: {
      type: 'text',
      value: options.value,
      placeholder: options.hint,
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
    },
  });
}

export type Check = { readonly element: HTMLLabelElement; readonly isOn: () => boolean };

/** Something that is off until somebody wants it. */
export function check(name: string, isOn: boolean, change: () => void = () => undefined): Check {
  const input = el('input', { with: { type: 'checkbox', checked: isOn }, on: { change } });
  return { element: el('label', { class: 'check' }, input, name), isOn: () => input.checked };
}
