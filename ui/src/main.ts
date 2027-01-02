import { adding } from './add.ts';
import { core, type Kept, type News, type Outcome } from './core.ts';
import { type Desk, isSame, named, type Page } from './desk.ts';
import { type Detail, detail } from './detail.ts';
import { ask, tell } from './dialog.ts';
import { button, el, fill } from './dom.ts';
import { choice, field, text } from './fields.ts';
import { arrived, type Note, notes, report, sentence } from './model.ts';
import { answer, forget } from './questions.ts';
import { rules } from './rules.ts';
import { side } from './side.ts';

const look = 1000;

let page: Page = 'rules';
let isChosen = false;
let news: News | undefined;
let kept: Kept | undefined;
/** What went wrong at the last look. */
let missed: string | undefined;
/** What went wrong with something that somebody did, and how things were then. */
let trouble: { readonly text: string; readonly at: string } | undefined;
let shown = '';
let open: Detail | undefined;
const put = new Set<number>();
/** When the user closed the notice about another program. */
let closed = 0;

const left = el('nav', { class: 'left', with: { 'aria-label': 'VPNs and rules' } });
const top = el('div', { class: 'notes', with: { role: 'status' } });
const body = el('main', { class: 'page' });

const desk: Desk = {
  act: async (work) => {
    trouble = undefined;
    let failed: string | undefined;
    try {
      await work();
    } catch (error) {
      failed = said(error);
    }
    await refresh(true);
    if (failed !== undefined) {
      trouble = { text: failed, at: moment() };
      draw(true);
    }
  },
  status: () => news?.status ?? null,
  kept: () => kept,
  bring: () => void bring(() => core.choose()),
  kinds: () => news?.kinds ?? [],
  changes: () => news?.changes ?? [],
  open: (next) => {
    page = next;
    isChosen = true;
    trouble = undefined;
    draw(true);
  },
  present: (name) => {
    desk.open({ name });
    const [here, flip] = ['.item[aria-current]', '.switch'].map((what) =>
      document.querySelector<HTMLElement>(what),
    );
    here?.scrollIntoView({ block: 'nearest' });
    flip?.focus();
  },
};

function said(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The service, and the VPN that somebody looks at. When these change, what went wrong before is over. */
function moment(): string {
  const here = page === 'rules' ? undefined : page.name;
  const line = news?.status?.lines.find((other) => other.name === here);
  return JSON.stringify([news?.status === null, news?.held, line?.name, line?.condition]);
}

async function bring(work: () => Promise<readonly Outcome[]>): Promise<void> {
  let outcomes: readonly Outcome[] = [];
  await desk.act(async () => {
    outcomes = await work();
  });
  const names = outcomes.flatMap((outcome) => (outcome.added ? [outcome.added.name] : []));
  const lines = report(outcomes);
  if (lines.length > 0 || names.length > 1) {
    await tell(arrived(names), el('ul', {}, ...lines.map((line) => el('li', {}, line))));
  }
  const [first] = names;
  if (first !== undefined) {
    desk.present(first);
  }
}

const actions = {
  install: 'Install service',
  update: 'Update service',
  empty: 'Begin empty',
  open: 'Open the internet again',
  close: 'Close',
} as const;

/** The old files are kept, but nothing in the window can bring them back. */
async function empties(): Promise<void> {
  const sure = await ask({
    title: 'Begin without VPNs?',
    body: [el('p', {}, 'Traffic goes directly after this')],
    action: 'Begin empty',
    kind: 'danger',
    accept: () => true,
  });
  if (sure) {
    await desk.act(core.allOff);
  }
}

function note({ text: what, isTrouble, action }: Note): HTMLElement {
  const install =
    action &&
    button(
      actions[action],
      () =>
        void (action === 'empty'
          ? empties()
          : action === 'close'
            ? desk.act(async () => {
                closed = Date.now();
              })
            : desk.act(action === 'open' ? core.openInternet : core.install)),
    );
  if (install) {
    install.dataset['name'] = 'install';
  }
  return el(
    'div',
    { class: `note ${isTrouble ? 'trouble' : ''}` },
    el('p', {}, sentence(what)),
    install,
  );
}

/** The page for a window that is too narrow for the list on the left. */
function picker(): HTMLElement {
  const names = (news?.status?.lines ?? []).map((line) => [line.name, line.name] as const);
  const options = [...names, ['-rules', 'Rules'] as const];
  return named(
    choice('Show', options, page === 'rules' ? '-rules' : page.name, (chosen) =>
      desk.open(chosen === '-rules' ? 'rules' : { name: chosen }),
    ),
    'show',
  );
}

function empty(): HTMLElement {
  return el(
    'div',
    { class: 'empty' },
    el('h1', {}, 'No VPN yet'),
    el('p', { class: 'muted' }, 'Drop or paste a .conf or .ovpn file, a folder or a zip'),
    named(button('Import file', desk.bring, { kind: 'primary', icon: 'add' }), 'first'),
    ...adding(desk).map((kind) => named(button(kind.name, kind.choose), `first ${kind.name}`)),
  );
}

function content(): HTMLElement | undefined {
  open = undefined;
  const lines = news?.status?.lines;
  if (!lines) {
    return undefined;
  }
  if (lines.length === 0) {
    return empty();
  }
  if (page === 'rules') {
    return rules(desk);
  }
  const { name } = page;
  const line = lines.find((other) => other.name === name) ?? lines[0];
  if (!line) {
    return undefined;
  }
  page = { name: line.name };
  open = detail(desk, line);
  return open.element;
}

/** Everything but the numbers, which change all the time. */
function shape(): string {
  const lines = news?.status?.lines.map((line) => ({ ...line, received: 0, sent: 0, since: 0 }));
  return JSON.stringify([
    page,
    { ...news, status: { ...news?.status, lines } },
    kept,
    missed,
    trouble,
  ]);
}

/** Whether somebody is typing, which a look at the service must not disturb. */
function isTyping(): boolean {
  const typed = document.activeElement;
  return (
    typed instanceof HTMLInputElement && body.contains(typed) && typed.value !== typed.defaultValue
  );
}

/** Makes the page again when something changed, and gives the focus back to what had it. */
function draw(isAsked: boolean): void {
  if (!news) {
    return;
  }
  const line = news.status?.lines.find(
    (other) => page !== 'rules' && isSame(page, { name: other.name }),
  );
  if (!isAsked && (shape() === shown || isTyping())) {
    if (line) {
      open?.update(line);
    }
    return;
  }
  const before = document.activeElement;
  const focused = before instanceof HTMLElement ? before.dataset['name'] : undefined;
  const ago = news.status?.disturbed_ago ?? 0;
  // One that was closed stays closed until it happens again.
  const isNew = Date.now() - ago * 1000 > closed;
  const list = notes(news).filter((one) => one.action !== 'close' || isNew);
  const first = [missed, trouble?.text].flatMap((what) =>
    what === undefined ? [] : [{ text: what, isTrouble: true }],
  );
  const all = [...first, ...list];
  fill(top, ...all.map(note));
  fill(body, content());
  fill(left, side(desk, page), picker());
  shown = shape();
  const next = [...document.querySelectorAll('[data-name]')].find(
    (element) => element instanceof HTMLElement && element.dataset['name'] === focused,
  );
  if (next instanceof HTMLElement) {
    next.focus({ preventScroll: true });
  }
}

/** Puts each new question before the user once. After that the page of the VPN has a button for it. */
function question(): void {
  const all = (news?.status?.lines ?? []).flatMap((line) => (line.asked ? [line.asked] : []));
  forget(all.map((one) => one.number));
  const next = all.find((one) => !put.has(one.number));
  if (next && !document.querySelector('dialog, .menu')) {
    put.add(next.number);
    void answer(desk, next);
  }
}

async function refresh(isAsked = false): Promise<void> {
  try {
    news = await core.news();
    const first =
      news.status?.lines.find((line) => line.condition !== 'off') ?? news.status?.lines[0];
    if (!isChosen && first) {
      isChosen = true;
      page = { name: first.name };
    }
    kept = news.status === null ? undefined : await core.settings();
    missed = undefined;
  } catch (error) {
    missed = said(error);
  }
  if (trouble && trouble.at !== moment()) {
    trouble = undefined;
  }
  draw(isAsked);
  question();
}

async function paste(content: string): Promise<void> {
  const name = text();
  const made = await ask({
    title: 'Import',
    action: 'Import',
    body: [field('Name', name)],
    accept: () => name.value.trim() || undefined,
  });
  if (made !== undefined) {
    await bring(() => core.pasted(made, content));
  }
}

addEventListener('paste', (event) => {
  const content = event.clipboardData?.getData('text/plain') ?? '';
  if (/^\s*(\[interface\]|client\s*$|remote\s)/im.test(content) && news?.status) {
    event.preventDefault();
    void paste(content);
  }
});

addEventListener('dropped', (event) => {
  if (event instanceof CustomEvent && Array.isArray(event.detail)) {
    const paths = event.detail.filter((path) => typeof path === 'string');
    void bring(() => core.dropped(paths));
  }
});

async function watch(): Promise<void> {
  // A window that nobody sees asks nothing.
  if (!document.hidden) {
    await refresh();
  }
  setTimeout(() => void watch(), look);
}

document.querySelector('#app')?.append(left, el('div', { class: 'right' }, top, body));
void watch();
