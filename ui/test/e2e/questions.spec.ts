import { accessible, asked, expect, open, test } from './app.ts';

test('asks for a password once and keeps it only when told to', async ({ page }) => {
  await open(page, 'full', {
    text: { purpose: 'password', user: 'eva', reason: 'the server did not take the password' },
  });
  const dialog = page.getByRole('dialog', { name: 'Sign in to office' });
  await expect(dialog).toContainText('eva');
  await expect(dialog).toContainText('The server did not take the password');
  await accessible(page);
  await expect(page.getByLabel('Password')).toHaveAttribute('type', 'password');
  await page.getByLabel('Password').fill('secret');
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  await expect
    .poll(() => asked(page))
    .toEqual([
      ['answer', { name: 'office', number: 7, answer: { text: { text: 'secret', keep: false } } }],
    ]);
});

test('leaves a question standing that was closed', async ({ page }) => {
  await open(page, 'full', { code: { text: 'Enter the code of your phone' } });
  await expect(page.getByRole('dialog')).toContainText('Enter the code of your phone');
  await page.keyboard.press('Escape');
  await page.waitForTimeout(1500);
  await expect(page.getByRole('dialog')).toBeHidden();
  await page
    .getByRole('navigation')
    .getByRole('button', { name: /^office/ })
    .click();
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByLabel('Code').fill('123456');
  await page.getByRole('dialog').getByRole('button', { name: 'Sign in' }).click();
  await expect
    .poll(() => asked(page))
    .toEqual([
      ['answer', { name: 'office', number: 7, answer: { text: { text: '123456', keep: false } } }],
    ]);
});

test('shows a certificate, and enter does not trust it', async ({ page }) => {
  await open(page, 'full', {
    certificate: {
      fingerprint: 'ab'.repeat(32),
      subject: '<b>vpn.example.com</b>',
      issuer: 'itself',
      problem: 'signed by itself',
    },
  });
  const dialog = page.getByRole('dialog', { name: 'Is this the server of office?' });
  await expect(dialog).toContainText('abab abab');
  await expect(dialog).toContainText('<b>vpn.example.com</b>');
  await accessible(page);
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  expect(await asked(page)).toEqual([]);
});

test('names the place that the browser goes to', async ({ page }) => {
  await open(page, 'full', { browser: { address: 'https://sso.example.com/start?x=1' } });
  await expect(page.getByRole('dialog')).toContainText('sso.example.com');
  await page.getByRole('button', { name: 'Open the browser' }).click();
  await expect(page.getByRole('dialog')).toBeHidden();
  await expect
    .poll(() => asked(page))
    .toEqual([
      ['browse', { name: 'office', number: 7 }],
      ['answer', { name: 'office', number: 7, answer: { opened: {} } }],
    ]);
});

test('shows what a server wants to change, and agrees to nothing by itself', async ({ page }) => {
  const change = {
    domains: ['example.org'],
    wants: ['198.51.100.7/32'],
    wants_in_all: 1,
    networks: Array.from({ length: 50 }, (_, at) => `10.${at}.0.0/16`),
    in_all: 60,
    gone: ['corp.example'],
    names: true,
  };
  await open(page, 'full', { change });
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('The server of office wants a change');
  await expect(dialog).toContainText('example.org');
  await expect(dialog).toContainText('198.51.100.7/32');
  await expect(dialog).toContainText('10.7.0.0/16 and 52 more, 60 in all');
  await expect(dialog).toContainText('corp.example');
  await expect(dialog).toContainText('Looked up in the open');
  await accessible(page);
  await page.keyboard.press('Enter');
  expect(await asked(page)).toEqual([]);
  await expect(dialog).toBeHidden();
  await page
    .getByRole('navigation')
    .getByRole('button', { name: /^office/ })
    .click();
  await page.getByRole('button', { name: 'Look at the change' }).click();
  await dialog.getByRole('button', { name: 'Allow' }).click();
  await expect
    .poll(() => asked(page))
    .toEqual([['answer', { name: 'office', number: 7, answer: { agree: {} } }]]);
});

test('puts the question of each VPN, and closes one that is over', async ({ page }) => {
  await open(page, 'full', { text: { purpose: 'shared-secret', user: null } });
  const first = page.getByRole('dialog', { name: 'Shared secret of office' });
  await expect(first.getByRole('button', { name: 'Next' })).toBeVisible();
  await page.evaluate(() => {
    const { lines, sample } = Object(window).made;
    const question = { text: { purpose: 'password', user: 'eva' } };
    lines.push({
      ...sample,
      name: 'later',
      condition: 'asks',
      asked: { name: 'later', number: 8, question },
    });
  });
  await page.keyboard.press('Escape');
  const second = page.getByRole('dialog', { name: 'Sign in to later' });
  await expect(second).toBeVisible();
  await page.evaluate(() =>
    Object.assign(Object(window).made.lines.at(-1), { condition: 'off', asked: undefined }),
  );
  await expect(second).toBeHidden();
  await page.waitForTimeout(1500);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(await asked(page)).toEqual([]);
});

test('the focus comes back also when the page changed meanwhile', async ({ page }) => {
  await open(page);
  await page.getByRole('switch', { name: 'work' }).focus();
  await page.evaluate(() => {
    const question = { text: { purpose: 'password', user: 'eva' } };
    Object.assign(Object(window).made.lines[0], {
      condition: 'asks',
      asked: { name: 'work', number: 9, question },
    });
  });
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.evaluate(() => Object.assign(Object(window).made.lines[0], { problem: 'x' }));
  await page.waitForTimeout(1500);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('switch', { name: 'work' })).toBeFocused();
});

test('a VPN that waits says so in red, and why', async ({ page }) => {
  await open(page, 'full', { text: { purpose: 'password', user: 'eva' } });
  await page.evaluate(() =>
    Object.assign(Object(window).made.lines.at(-1), { problem: 'the password is wrong' }),
  );
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /^office/ }).click();
  await expect(page.getByRole('main').getByText('Waits for you')).toHaveClass('state lost');
  await expect(page.getByRole('main').getByText('The password is wrong')).toHaveClass('trouble');
});
