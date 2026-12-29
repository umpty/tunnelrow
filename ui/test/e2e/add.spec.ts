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
  await dialog.getByLabel('Allow weak ciphers').check();
  await dialog.getByRole('button', { name: 'Add' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('there is a VPN with this name already');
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
  await dialog.getByLabel('Send the password unprotected').check();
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
  await expect(main).toContainText('Weak ciphers');
  await expect(main).toContainText('Server not proven');
  await expect(main).toContainText('Another program uses IPsec');
  await expect(main).toContainText('later');
  await expect(main).toContainText('vpn-3.example.net');
  await accessible(page);
  // They come and go while it is on.
  await page.evaluate(() =>
    Object.assign(Object(window).made.lines[0], { warnings: ['same-port'] }),
  );
  await expect(main).toContainText('Shares its port with another program');
  await expect(main).not.toContainText('Weak ciphers');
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
