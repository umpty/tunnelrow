import type { Page } from '@playwright/test';
import { accessible, asked, expect, open, test } from './app.ts';

const item = (page: Page, name: string) =>
  page.getByRole('navigation').getByRole('button', { name: new RegExp(`^${name}`) });

async function last(page: Page): Promise<unknown> {
  return Object((await asked(page)) ?? []).at(-1);
}

async function makeChain(page: Page): Promise<void> {
  await page.getByRole('button', { name: 'Add a VPN to the path' }).click();
  await page.getByRole('menuitem', { name: 'nl-ams-wg-001' }).click();
  await page.getByLabel('Name').fill('quiet');
  await page.getByRole('button', { name: 'Make chain' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'quiet' })).toBeVisible();
}

test('starts with a VPN that is on, and everything about it', async ({ page }) => {
  await open(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('work');
  await expect(page.getByText('On for 2 h 14 min')).toBeVisible();
  await expect(page.getByText('Its own networks: 10.9.0.0/16')).toBeVisible();
  await expect(page.getByText('10.2.0.1')).toBeVisible();
});

test('switches a VPN on and off, also with the keyboard', async ({ page }) => {
  await open(page);
  await item(page, 'nl-ams-wg-001').click();
  const flip = page.getByRole('switch', { name: 'nl-ams-wg-001' });
  await flip.click();
  await expect(flip).toBeChecked();
  await page.keyboard.press('Space');
  await expect(flip).not.toBeChecked();
  await expect(flip).toBeFocused();
  expect(await asked(page)).toEqual([
    ['on', { names: ['nl-ams-wg-001'] }],
    ['off', { names: ['nl-ams-wg-001'] }],
  ]);
});

test('says what is wrong with a VPN in words', async ({ page }) => {
  await open(page);
  await expect(item(page, 'se-sto-wg-204')).toContainText('No answer');
  await item(page, 'se-sto-wg-204').click();
  await expect(page.getByText('No answer from the DNS server')).toBeVisible();
  await page.evaluate(() => Object.assign(Object(window).made.lines[2], { open: true }));
  await expect(page.getByText('Traffic still goes around this VPN')).toBeVisible();
});

test('offers the service when it is not there', async ({ page }) => {
  await open(page, 'missing');
  await expect(page.getByText('The service does not run')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Add VPN' })).toBeDisabled();
  await page.getByRole('button', { name: 'Install service' }).click();
  await expect(page.getByRole('switch', { name: 'work' })).toBeVisible();
});

test('starts empty with one thing to do', async ({ page }) => {
  await open(page, 'empty');
  await page.getByRole('button', { name: 'Import file' }).click();
  expect(await asked(page)).toEqual([['choose', {}]]);
});

test('makes a chain by adding to the path, only with the keyboard', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Add a VPN to the path' }).focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('alert')).toHaveText('Give it a name');
  await page.keyboard.type('quiet');
  await page.keyboard.press('Enter');
  const steps = page.getByRole('list', { name: 'Path' }).getByRole('listitem');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('quiet');
  await expect(steps).toHaveText([/^This/, 'work', 'nl-ams-wg-001', '', 'Internet']);
  await page.getByRole('button', { name: 'Add a VPN to the path' }).click();
  await page.getByRole('menuitem', { name: 'se-sto-wg-204' }).click();
  await page.getByRole('button', { name: 'se-sto-wg-204', exact: true }).last().click();
  await page.getByRole('menuitem', { name: 'Earlier' }).click();
  await page.getByRole('list', { name: 'Path' }).getByRole('button', { name: 'work' }).click();
  await page.getByRole('menuitem', { name: 'Take out' }).click();
  await expect(steps).toHaveText([/^This/, 'se-sto-wg-204', 'nl-ams-wg-001', '', 'Internet']);
});

test('adds a rule for a VPN, and shows it there', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Add rule' }).click();
  await page.getByLabel('Addresses or networks').fill('nonsense');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await page.getByLabel('Addresses or networks').fill('192.0.2.7');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('192.0.2.7/32')).toBeVisible();
  await page.getByRole('button', { name: 'Rule 1' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Rules');
  await expect(page.getByLabel('Rule 1 goes')).toHaveValue('work');
});

test('chooses what happens when it drops', async ({ page }) => {
  await open(page);
  await page.getByLabel('When it drops').selectOption('Go directly');
  expect(Object(await last(page))[1].settings.guards).toEqual({ work: 'never' });
});

test('adds, orders and removes rules, with the rest always last', async ({ page }) => {
  await open(page);
  await item(page, 'Rules').click();
  for (const network of ['10.9.0.0/16', '192.0.2.7']) {
    await page.getByRole('button', { name: 'New rule' }).click();
    await page.getByLabel('Addresses or networks').fill(network);
    await page.getByRole('button', { name: 'Add', exact: true }).click();
  }
  await page.getByRole('button', { name: 'Move rule 2 up' }).click();
  await page.getByLabel('Rule 1 goes').selectOption('Blocked');
  await page.getByRole('button', { name: 'Remove rule 2' }).click();
  await page.getByLabel('Everything else goes').selectOption('nl-ams-wg-001');
  await expect(page.getByRole('main').getByRole('listitem').last()).toContainText(
    'Everything else',
  );
  const through = { target: { through: 'nl-ams-wg-001' }, guard: null };
  expect(await last(page)).toEqual([
    'arrange',
    {
      version: 1,
      settings: {
        chains: [],
        guards: {},
        otherwise: through,
        rules: [{ what: { networks: ['192.0.2.7/32'] }, to: 'block', guard: null }],
      },
    },
  ]);
});

test('says where an address goes, and shows what the service refuses', async ({ page }) => {
  await open(page);
  await item(page, 'Rules').click();
  await page.getByLabel('Where does this address go?').fill('10.9.0.1');
  await page.keyboard.press('Enter');
  await expect(page.getByText('Through work, network 10.9.0.0/16 of work')).toBeVisible();
  await page.getByLabel('Where does this address go?').fill('nonsense');
  await page.getByRole('button', { name: 'Look' }).click();
  await expect(page.getByText('This is not an address')).toBeVisible();
});

test('takes a pasted file and names the script in it', async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', '[Interface]\nPrivateKey = x');
    dispatchEvent(new ClipboardEvent('paste', { clipboardData }));
  });
  await page.getByLabel('Name').fill('home');
  await page.getByRole('dialog').getByRole('button', { name: 'Import' }).click();
  await expect(page.getByRole('dialog', { name: 'home was added' })).toContainText(
    'home: script left out, line 4 (PostUp)',
  );
});

test('asks for the exit address only when told to, and before it removes', async ({ page }) => {
  await open(page);
  expect(await asked(page)).toEqual([]);
  await page.getByRole('button', { name: 'Ask' }).click();
  await expect(page.getByText('203.0.113.1')).toBeVisible();
  await item(page, 'nl-ams-wg-001').click();
  await page.getByRole('button', { name: 'More about nl-ams-wg-001' }).click();
  await page.getByRole('menuitem', { name: 'Remove' }).click();
  await page.keyboard.press('Escape');
  expect(await asked(page)).toEqual([['exit', { name: 'work' }]]);
  await page.getByRole('button', { name: 'More about nl-ams-wg-001' }).click();
  await page.getByRole('menuitem', { name: 'Remove' }).click();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeHidden();
  expect(await asked(page)).toEqual([['exit', { name: 'work' }]]);
  await item(page, 'work').click();
  await page.getByRole('button', { name: 'More about work' }).click();
  await page.getByRole('menuitem', { name: 'Remove' }).click();
  await page.getByRole('button', { name: 'Switch off and remove' }).click();
  await expect(page.getByRole('switch', { name: 'work' })).not.toBeChecked();
  // The address of before is not shown for the next time.
  await expect(page.getByText('203.0.113.1')).toBeHidden();
  expect(await asked(page)).toEqual([
    ['exit', { name: 'work' }],
    ['off', { names: ['work'] }],
    ['remove', { name: 'work' }],
  ]);
});

for (const width of [320, 390, 1024, 1440]) {
  for (const scheme of ['light', 'dark'] as const) {
    test(`fits ${width} pixels in ${scheme}`, async ({ page }, info) => {
      await page.setViewportSize({ width, height: 640 });
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
      await open(page);
      const shot = async (name: string): Promise<void> => {
        const isWide = await page.evaluate(() =>
          [...document.querySelectorAll('.page, .left, html')].some(
            (one) => one.scrollWidth > one.clientWidth,
          ),
        );
        expect(isWide).toBe(false);
        await accessible(page);
        // In WebKit a picture needs a style that the policy of the page refuses.
        if (info.project.name === 'chromium') {
          await page.screenshot({ path: info.outputPath(`${name}-${width}-${scheme}.png`) });
        }
      };
      await page.getByRole('button', { name: 'Add rule' }).click();
      await page.getByLabel('Addresses or networks').fill('10.9.0.0/16, 192.168.40.0/24');
      await shot('dialog');
      await page.getByRole('button', { name: 'Add', exact: true }).click();
      await shot('vpn');
      await makeChain(page);
      await shot('chain');
      if (width < 640) {
        await page.getByLabel('Show').selectOption('Rules');
      } else {
        await item(page, 'Rules').click();
      }
      await expect(page.getByLabel('Rule 1 goes')).toBeVisible();
      await shot('rules');
    });
  }
}

test('begins empty only when somebody is sure', async ({ page }) => {
  await open(page, 'closed');
  await expect(page.getByText('state.json is damaged')).toBeVisible();
  await page.getByRole('button', { name: 'Begin empty' }).click();
  const dialog = page.getByRole('dialog', { name: 'Begin without VPNs?' });
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await dialog.getByRole('button', { name: 'Begin empty' }).click();
  await expect(page.getByText('state.json is damaged')).toBeHidden();
  expect(await asked(page)).toEqual([['all-off', {}]]);
});

test('opens the internet when the service is dead and holds it', async ({ page }) => {
  await open(page, 'held');
  await expect(
    page.getByText('tunnelrow does not run and holds the internet closed'),
  ).toBeVisible();
  await page.getByRole('button', { name: 'Open the internet again' }).click();
  await expect(page.getByRole('button', { name: 'Install service' })).toBeVisible();
  expect(await asked(page)).toEqual([['open-internet', {}]]);
});

test('a red line goes when it is not true any more', async ({ page }) => {
  await open(page);
  const top = page.locator('.notes');
  const refuse = (what: Record<string, string>): Promise<void> =>
    page.evaluate((said) => Object.assign(Object(window).made.state.refuse, said), what);
  await refuse({ settings: 'the service does not answer' });
  await expect(top).toHaveText('The service does not answer');
  await expect(top).toBeEmpty();

  const flip = page.getByRole('switch');
  await refuse({ off: 'it cannot be switched off' });
  await flip.click();
  await expect(top).toHaveText('It cannot be switched off');
  await page.waitForTimeout(2500);
  await expect(top).toHaveText('It cannot be switched off');
  await page.getByRole('button', { name: /^nl-ams/ }).click();
  await expect(top).toBeEmpty();

  await page.getByRole('button', { name: /^work/ }).click();
  await refuse({ off: 'it cannot be switched off' });
  await flip.click();
  await expect(top).toHaveText('It cannot be switched off');
  await page.evaluate(() => Object.assign(Object(window).made.lines[0], { condition: 'lost' }));
  await expect(top).toBeEmpty();
});

test('a refused installation is forgotten once the service is there', async ({ page }) => {
  await open(page, 'missing');
  await page.evaluate(() =>
    Object.assign(Object(window).made.state.refuse, { install: 'the service was not installed' }),
  );
  await page.getByRole('button', { name: 'Install service' }).click();
  await expect(page.locator('.notes')).toContainText('The service was not installed');
  await page.evaluate(() => Object.assign(Object(window).made.state, { missing: false }));
  await expect(page.locator('.notes')).toBeEmpty();
});

test('the switch keeps its form next to a long name', async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    const { lines } = Object(window).made;
    Object.assign(lines[0], { name: 'n'.repeat(60) });
    Object.assign(lines[1], { name: 'm'.repeat(60) });
  });
  const look = (): Promise<unknown> =>
    page.getByRole('switch').evaluate((element) => {
      const { width } = element.getBoundingClientRect();
      const knob = getComputedStyle(element, '::after');
      return { width, isFilled: knob.backgroundColor !== 'rgba(0, 0, 0, 0)', at: knob.transform };
    });
  const go = (width: number, name: string): Promise<unknown> =>
    width > 640
      ? page.getByRole('button', { name: new RegExp(`^${name}`) }).click()
      : page.getByLabel('Show').selectOption(name);
  for (const width of [860, 390]) {
    await page.setViewportSize({ width, height: 568 });
    await go(width, 'n'.repeat(60));
    await expect(page.getByRole('switch')).toBeChecked();
    await page.waitForTimeout(300);
    const on = await look();
    expect(on).toMatchObject({ width: 36, isFilled: true });
    await go(width, 'm'.repeat(60));
    await expect(page.getByRole('switch')).not.toBeChecked();
    // Not only another colour: another place, and a ring in place of a disc.
    expect(await look()).toMatchObject({ width: 36, isFilled: false, at: 'none' });
    expect(on).not.toMatchObject({ at: 'none' });
  }
});

test('what another program did is a notice that can be closed', async ({ page }) => {
  await open(page);
  await page.evaluate(() =>
    Object.assign(Object(window).made.state, { more: { disturbed: true, disturbed_ago: 60 } }),
  );
  const note = page.getByText(
    /^Another program switched the protection off at .*\. It is on again$/,
  );
  await expect(note).toBeVisible();
  await expect(page.locator('.note.trouble')).toHaveCount(0);
  await page.getByRole('button', { name: 'Close' }).click();
  await expect(note).toBeHidden();
  await page.waitForTimeout(1500);
  await expect(note).toBeHidden();
  await page.evaluate(() =>
    Object.assign(Object(window).made.state, { more: { disturbed: true, disturbed_ago: 0 } }),
  );
  await expect(note).toBeVisible();
});

test('a look at the service does not disturb what somebody types', async ({ page }) => {
  await open(page);
  await item(page, 'Rules').click();
  await page.getByLabel('Where does this address go?').pressSequentially('10.9');
  await page.evaluate(() => Object.assign(Object(window).made.lines[0], { condition: 'lost' }));
  await page.waitForTimeout(1500);
  await expect(page.getByLabel('Where does this address go?')).toHaveValue('10.9');
  await expect(page.getByLabel('Where does this address go?')).toBeFocused();
});
