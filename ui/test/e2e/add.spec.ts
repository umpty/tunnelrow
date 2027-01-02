import { accessible, asked, expect, open, test } from './app.ts';

test('adds L2TP only with the keyboard, as strict as it can be', async ({ page }) => {
  await open(page);
  const add = page.getByRole('button', { name: 'Add VPN' });
  await add.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('menuitem')).toHaveText(['File', 'L2TP over IPsec']);
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'L2TP over IPsec' });
  await expect(dialog.getByLabel('Name', { exact: true })).toBeFocused();
  await accessible(page);
  const wrong = dialog.getByRole('alert');
  for (const [label, typed, missing] of [
    ['Name', 'office', 'Name is missing'],
    ['Server', 'vpn.example.com', 'Server is missing'],
    ['User name', 'eva', 'User name is missing'],
    ['Networks', '10.20.0.0/16 10.30.0.7', 'A network looks like 10.20.0.0/16'],
  ] as const) {
    await page.keyboard.press('Enter');
    await expect(wrong).toHaveText(missing);
    await dialog.getByLabel(label, { exact: true }).focus();
    await page.keyboard.type(typed);
  }
  await dialog.getByLabel('Domains').fill('office.example, lab.example');
  await expect(dialog.getByRole('checkbox', { checked: true })).toHaveCount(0);
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('heading', { name: 'office', level: 1 })).toBeVisible();
  const says = {
    server: 'vpn.example.com',
    user: 'eva',
    networks: ['10.20.0.0/16', '10.30.0.7/32'],
    domains: ['office.example', 'lab.example'],
    old_ciphers: false,
    plain_password: false,
  };
  expect(await asked(page)).toEqual([['add', { kind: 'l2tp', name: 'office', says }]]);
});

test('keeps what was typed when the service refuses it', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Add VPN' }).click();
  await page.getByRole('menuitem', { name: 'L2TP over IPsec' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill('work');
  await dialog.getByLabel('Server', { exact: true }).fill('192.0.2.1');
  await dialog.getByLabel('User name').fill('eva');
  await dialog.getByLabel('Carries').selectOption('Everything');
  await expect(dialog.getByLabel('Networks', { exact: true })).toBeHidden();
  await dialog.getByLabel('Allow weak encryption').check();
  await dialog.getByRole('button', { name: 'Add' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('There is a VPN with this name already');
  await expect(dialog.getByLabel('Server', { exact: true })).toHaveValue('192.0.2.1');
  await dialog.getByLabel('Name', { exact: true }).fill('home');
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  const sent = await asked(page);
  expect(sent).toHaveLength(2);
  expect(sent).toHaveProperty('1.1.says', {
    server: '192.0.2.1',
    user: 'eva',
    networks: ['0.0.0.0/0'],
    domains: [],
    old_ciphers: true,
    plain_password: false,
  });
});

test('sends each choice about safety as itself', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Add VPN' }).click();
  await page.getByRole('menuitem', { name: 'L2TP over IPsec' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill('home');
  await dialog.getByLabel('Server', { exact: true }).fill('192.0.2.1');
  await dialog.getByLabel('User name').fill('eva');
  await dialog.getByLabel('Carries').selectOption('Everything');
  await dialog.getByLabel('Allow a server that cannot prove itself').check();
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  expect(await asked(page)).toHaveProperty('0.1.says.old_ciphers', false);
  expect(await asked(page)).toHaveProperty('0.1.says.plain_password', true);
});

test('knows FortiGate only when the program does', async ({ page }) => {
  await open(page, 'all');
  await page.getByRole('button', { name: 'Add VPN' }).click();
  await expect(page.getByRole('menuitem')).toHaveText(['File', 'L2TP over IPsec', 'FortiGate']);
  await page.getByRole('menuitem', { name: 'FortiGate' }).click();
  const dialog = page.getByRole('dialog', { name: 'FortiGate' });
  await accessible(page);
  await dialog.getByLabel('Name', { exact: true }).fill('branch');
  await dialog.getByLabel('Server', { exact: true }).fill('vpn.example.com:10443');
  await expect(dialog.getByLabel('Sign in with the browser')).not.toBeChecked();
  await dialog.getByLabel('Sign in with the browser').check();
  await expect(dialog.getByLabel('User name')).toBeHidden();
  await dialog.getByRole('button', { name: 'Add' }).click();
  await expect(dialog).toBeHidden();
  const says = {
    server: 'vpn.example.com:10443',
    user: '',
    realm: null,
    browser: true,
    domains: [],
  };
  expect(await asked(page)).toEqual([['add', { kind: 'fortigate', name: 'branch', says }]]);
});

test('offers the other kinds when there is no VPN yet', async ({ page }) => {
  await open(page, 'empty');
  await page.getByRole('button', { name: 'L2TP over IPsec' }).click();
  await expect(page.getByRole('dialog', { name: 'L2TP over IPsec' })).toBeVisible();
});

test('says what is not as safe as it could be', async ({ page }) => {
  await open(page, 'weak');
  const main = page.getByRole('main');
  await expect(main).toContainText('Weak encryption');
  await expect(main).toContainText('Server could not be verified');
  await expect(main).toContainText('Another program uses IPsec');
  await expect(main).toContainText('later');
  await expect(main).toContainText('vpn-3.example.net');
  await accessible(page);
  // They come and go while it is on.
  await page.evaluate(() =>
    Object.assign(Object(window).made.lines[0], { warnings: ['same-port'] }),
  );
  await expect(main).toContainText('Shares its port with another program');
  await expect(main).not.toContainText('Weak encryption');
  await page.evaluate(() => Object.assign(Object(window).made.lines[0], { warnings: [] }));
  await expect(main).not.toContainText('Shares its port');
});

for (const scheme of ['light', 'dark'] as const) {
  for (const [width, height] of [
    [390, 360],
    [860, 568],
  ] as const) {
    test(`the form fits ${width} pixels in ${scheme}`, async ({ page, browserName }, info) => {
      // In WebKit a picture needs a style that the policy of the page refuses.
      const shot = async (name: string): Promise<void> => {
        if (browserName === 'chromium') {
          await page.screenshot({ path: info.outputPath(`${name}-${width}-${scheme}.png`) });
        }
      };
      await page.emulateMedia({ colorScheme: scheme });
      await page.setViewportSize({ width, height });
      await open(page, 'weak');
      await shot('page');
      await page.getByRole('button', { name: 'Add VPN' }).click();
      await page.getByRole('menuitem', { name: 'L2TP over IPsec' }).click();
      const dialog = page.getByRole('dialog');
      const box = await dialog.boundingBox();
      expect(box?.width).toBeLessThanOrEqual(width);
      expect(box?.height).toBeLessThanOrEqual(height);
      expect(await dialog.evaluate((element) => element.scrollWidth - element.clientWidth)).toBe(0);
      await shot('form');
      if (width > 640) {
        // As the window opens, all of it can be seen.
        expect(await dialog.evaluate((one) => one.scrollHeight - one.clientHeight)).toBe(0);
      }
      await page.keyboard.press('Enter');
      await expect(dialog.getByRole('alert')).toHaveText('Name is missing');
      await expect(dialog.getByRole('alert')).toBeInViewport();
      await dialog.getByRole('button', { name: 'Add' }).scrollIntoViewIfNeeded();
      await expect(dialog.getByRole('button', { name: 'Add' })).toBeInViewport();
      await shot('end');
      await accessible(page);
    });
  }
}

test('changes a VPN in the same form, and never shows what is kept', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'More about work' }).click();
  await page.getByRole('menuitem', { name: 'Change' }).click();
  const dialog = page.getByRole('dialog', { name: 'Change work' });
  await expect(dialog.getByLabel('Server', { exact: true })).toHaveValue('vpn.example.com');
  await expect(dialog.getByLabel('User name')).toHaveValue('eva');
  await expect(dialog.getByLabel('Networks', { exact: true })).toHaveValue('10.9.0.0/16');
  await expect(dialog.getByLabel('Allow weak encryption')).not.toBeChecked();
  await expect(dialog.getByLabel('Allow a server that cannot prove itself')).toBeChecked();
  await expect(dialog.getByRole('definition')).toHaveText(['Kept']);
  await expect(dialog.getByRole('term')).toHaveText(['Password']);
  await expect(dialog.locator('input[type="password"]')).toHaveCount(0);
  await accessible(page);
  await dialog.getByLabel('Domains').fill('*.office.example');
  await page.keyboard.press('Enter');
  await expect(dialog.getByRole('alert')).toHaveText('A domain looks like office.example');
  await dialog.getByLabel('Domains').fill('office.example');
  await dialog.getByRole('button', { name: 'Switch off and save' }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('switch', { name: 'work' })).toBeFocused();
  const says = {
    server: 'vpn.example.com',
    user: 'eva',
    networks: ['10.9.0.0/16'],
    domains: ['office.example'],
    old_ciphers: false,
    plain_password: true,
    local_name: 'laptop',
  };
  expect(await asked(page)).toEqual([
    ['form', { name: 'work' }],
    ['off', { names: ['work'] }],
    ['change', { kind: 'l2tp', name: 'work', group: null, says }],
  ]);
  // Not one that the program can add and not change.
  await page.evaluate(() => Object.assign(Object(window).made.lines[1], { kind: 'fortigate' }));
  await page.getByRole('button', { name: /^nl-ams/ }).click();
  await page.waitForTimeout(1500);
  await page.getByRole('button', { name: 'More about nl-ams-wg-001' }).click();
  await expect(page.getByRole('menuitem')).toHaveText(['Remove']);
});

test('a network that cannot be is refused before it is sent', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'More about work' }).click();
  await page.getByRole('menuitem', { name: 'Change' }).click();
  const dialog = page.getByRole('dialog');
  for (const wrong of ['10.0.0.1/99', '300.0.0.0/8', 'fd00::/129', 'office']) {
    await dialog.getByLabel('Networks', { exact: true }).fill(wrong);
    await page.keyboard.press('Enter');
    await expect(dialog.getByRole('alert')).toHaveText('A network looks like 10.20.0.0/16');
  }
});

test('shows the new VPN with its switch ready', async ({ page }) => {
  await open(page, 'empty');
  await page.evaluate(() => {
    for (let at = 10; at < 40; at += 1) {
      Object(window).made.lines.push({ ...Object(window).made.sample, name: `m-${at}` });
    }
  });
  await expect(page.getByRole('button', { name: 'm-39' })).toBeAttached();
  await page.getByRole('button', { name: 'Add VPN' }).click();
  await page.getByRole('menuitem', { name: 'L2TP over IPsec' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill('zebra');
  await dialog.getByLabel('Server', { exact: true }).fill('192.0.2.1');
  await dialog.getByLabel('User name').fill('eva');
  await dialog.getByLabel('Carries').selectOption('Everything');
  await page.evaluate(() => Object.assign(Object(window).made.state, { slow: 1500 }));
  await page.keyboard.press('Enter');
  // It was sent already, so there is nothing to cancel.
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeVisible();
  await expect(page.getByRole('switch', { name: 'zebra' })).toBeFocused();
  await expect(page.locator('.item[aria-current]')).toBeInViewport();
  await page.keyboard.press('Space');
  await expect(page.getByRole('switch', { name: 'zebra' })).toBeChecked();
});

test('says how many files came in, and opens the first', async ({ page }) => {
  await open(page);
  const drop = (detail: string[]): Promise<void> =>
    page.evaluate((paths) => {
      dispatchEvent(new CustomEvent('dropped', { detail: paths }));
    }, detail);
  await drop(['alone']);
  await expect(page.getByRole('switch', { name: 'alone' })).toBeFocused();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await drop(['a-1', 'a-2', 'a-3']);
  await expect(page.getByRole('dialog', { name: '3 VPNs added' })).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('switch', { name: 'a-1' })).toBeFocused();
});

test('a VPN that works is never red', async ({ page }) => {
  await open(page, 'weak');
  await page.evaluate(() =>
    Object.assign(Object(window).made.lines[0], { unasked: true, problem: 'something small' }),
  );
  const main = page.getByRole('main');
  await expect(main).toContainText('Names inside work are not found');
  await expect(main).toContainText('Something small');
  const red = await main.evaluate((element) => {
    const probe = document.createElement('p');
    probe.className = 'trouble';
    element.append(probe);
    const danger = getComputedStyle(probe).color;
    probe.remove();
    return [...element.querySelectorAll('*')].filter(
      (one) => getComputedStyle(one).color === danger,
    ).length;
  });
  expect(red).toBe(0);
  await expect(page.locator('.notes')).toBeEmpty();
  await accessible(page);
  await page.getByRole('button', { name: 'Add its domain' }).click();
  await expect(page.getByRole('dialog', { name: 'Change work' })).toBeVisible();
});
