type Events = {
  readonly [K in keyof HTMLElementEventMap]?: (event: HTMLElementEventMap[K]) => void;
};

type Options = {
  readonly class?: string;
  readonly on?: Events;
  /** `false` leaves an attribute out, `true` writes it without a value. */
  readonly with?: Readonly<Record<string, string | number | boolean | undefined>>;
};

export type Child = Node | string | undefined;

function listen<K extends keyof HTMLElementEventMap>(
  target: HTMLElement,
  events: Events,
  name: K,
): void {
  const listener = events[name];
  if (listener) {
    target.addEventListener(name, listener);
  }
}

function isEvent(target: HTMLElement, name: string): name is keyof HTMLElementEventMap {
  return `on${name}` in target || name.startsWith('composition') || name.startsWith('focus');
}

const reached: readonly string[] = ['button', 'input', 'select', 'summary'];

/** An element made of parts. Text is always text and never read as HTML. */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options: Options = {},
  ...children: readonly Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  // Without a number of their own, web views of macOS let the tab key pass over everything but fields for text.
  if (reached.includes(tag)) {
    element.tabIndex = 0;
  }
  if (options.class) {
    element.className = options.class;
  }
  for (const [name, value] of Object.entries(options.with ?? {})) {
    if (value !== undefined && value !== false) {
      element.setAttribute(name, value === true ? '' : String(value));
    }
  }
  for (const name of Object.keys(options.on ?? {})) {
    if (isEvent(element, name)) {
      listen(element, options.on ?? {}, name);
    }
  }
  element.append(...children.filter((child) => child !== undefined));
  return element;
}

const shapes = {
  add: 'M8 3v10M3 8h10',
  down: 'M4 6l4 4 4-4',
  more: 'M3 8h.01M8 8h.01M13 8h.01',
  remove: 'M4 4l8 8M12 4l-8 8',
  up: 'M4 10l4-4 4 4',
} as const;

export type IconName = keyof typeof shapes;

export function icon(name: IconName): SVGElement {
  const space = 'http://www.w3.org/2000/svg';
  const image = document.createElementNS(space, 'svg');
  image.setAttribute('viewBox', '0 0 16 16');
  image.setAttribute('aria-hidden', 'true');
  image.setAttribute('class', 'icon');
  const path = document.createElementNS(space, 'path');
  path.setAttribute('d', shapes[name]);
  image.append(path);
  return image;
}

type ButtonOptions = {
  readonly icon?: IconName;
  readonly kind?: 'primary' | 'danger' | 'plain';
  /** Only the picture is seen. The name is for everybody who does not see it. */
  readonly isBare?: boolean;
  readonly isOff?: boolean;
};

export function button(
  name: string,
  press: () => void,
  options: ButtonOptions = {},
): HTMLButtonElement {
  const title = options.isBare ? name : undefined;
  return el(
    'button',
    {
      class: `button ${options.kind ?? ''} ${options.isBare ? 'bare' : ''}`,
      with: {
        type: 'button',
        title,
        'aria-label': options.isBare ? name : undefined,
        disabled: options.isOff,
      },
      on: { click: press },
    },
    options.icon && icon(options.icon),
    options.isBare ? undefined : name,
  );
}

/** Puts other content in place of what an element holds. */
export function fill(parent: Element, ...children: readonly Child[]): void {
  parent.replaceChildren(...children.filter((child) => child !== undefined));
}
