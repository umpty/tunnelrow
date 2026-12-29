import type { Kept, Settings, Status } from './core.ts';
import { core } from './core.ts';

/** What the parts of the window can ask of the window. */
export type Desk = {
  /** Does something, shows what went wrong, and looks again. */
  readonly act: (work: () => Promise<unknown>) => Promise<void>;
  readonly status: () => Status | null;
  readonly kept: () => Kept | undefined;
  readonly bring: () => void;
  /** What can be added without a file. */
  readonly kinds: () => readonly string[];
  /** What of that can be changed later. */
  readonly changes: () => readonly string[];
  readonly open: (page: Page) => void;
  /** Opens one that is new or changed, with its switch ready. */
  readonly present: (name: string) => void;
};

/** A VPN or chain by its name, or the rules. */
export type Page = { readonly name: string } | 'rules';

export function isSame(one: Page, other: Page): boolean {
  return JSON.stringify(one) === JSON.stringify(other);
}

export function arrange(desk: Desk, change: (settings: Settings) => Settings): Promise<void> {
  const kept = desk.kept();
  return kept
    ? desk.act(() => core.arrange({ ...kept, settings: change(kept.settings) }))
    : Promise.resolve();
}

/** Gives an element a name by which it gets the focus back when the page is made again. */
export function named<T extends HTMLElement>(element: T, name: string): T {
  element.dataset['name'] = name;
  return element;
}
