// Runs one OpenID conformance plan against a local Heimdall (issue #20). See README.md.
// The suite gives the URLs that a user must visit. Playwright visits them, signs in at Heimdall, allows consent and
// confirms a sign-out when Heimdall asks, and uploads a screenshot when a module waits for a person's review.
//
// Usage: node run-plan.mjs <plan> <variant JSON> <config JSON file> [module filter]
// Trust the suite's certificate with NODE_EXTRA_CA_CERTS=../../.local/conformance/suite.crt. TLS checks stay on.
import { chromium } from 'playwright';
import fs from 'node:fs';

const SUITE = process.env.CONFORMANCE_SERVER ?? 'https://localhost.emobix.co.uk:8443/api/';
const [plan, variantJson, configFile, only] = process.argv.slice(2);
const EMAIL = process.env.HEIMDALL_CONFORMANCE_EMAIL;
const PASSWORD = process.env.HEIMDALL_CONFORMANCE_PASSWORD;
const CHROMIUM = process.env.CHROMIUM_PATH;
if (!plan || !configFile || !EMAIL || !PASSWORD) {
  console.error('Set HEIMDALL_CONFORMANCE_EMAIL and HEIMDALL_CONFORMANCE_PASSWORD, and pass a plan and a config file.');
  process.exit(2);
}

async function api(method, path, body) {
  const response = await fetch(SUITE + path, { method, body, headers: body ? { 'content-type': 'application/json' } : {} });
  const text = await response.text();
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}

let lastScreenshot = null;

async function visit(context, url) {
  const page = await context.newPage();
  try {
    await page.goto(url, { waitUntil: 'load', timeout: 20000 }).catch(() => {});
    await act(page);
  } catch (e) {
    // One stuck page fails only its module: the suite times the module out and the plan goes on.
    console.log('    visit: ' + e.message.split('\n')[0]);
  }
  try {
    // The suite asks for a screenshot of what the user saw, when the result needs a person's review.
    lastScreenshot = 'data:image/png;base64,' + (await page.screenshot()).toString('base64');
    return page.url();
  } finally {
    await page.close();
  }
}

async function act(page) {
  for (let step = 0; step < 6; step++) {
    await page.waitForTimeout(1500);
    const now = page.url();
    let leave;
    if (now.includes('/account/login?')) {
      // Two steps (U18). A request that names the account starts at the password step.
      // The form renders after the account list loads, so wait for a field before the check.
      await page.locator('#email, #password').first().waitFor();
      const email = page.locator('#email');
      if (await email.isVisible()) {
        await email.fill(EMAIL);
        await page.getByRole('button', { name: 'Continue' }).click();
      }
      await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
      leave = page.getByRole('button', { name: 'Sign in', exact: true }).click();
    } else if (now.includes('/account/select-account?')) {
      // A browser that signed out still lists the account. Its row opens the password step.
      leave = page.getByRole('button', { name: EMAIL }).first().click();
    } else if (now.includes('/account/consent?')) {
      // prompt=consent shows the consent page also for a client that needs no consent.
      leave = page.getByRole('button', { name: 'Allow', exact: true }).click();
    } else if (now.includes('/account/logout')) {
      leave = page.getByRole('button', { name: 'Sign out' }).click();
    } else {
      return;
    }
    // Wait until the page leaves, so that the next step does not act on a page that is going away.
    await leave;
    await page.waitForURL((u) => u.href !== now, { timeout: 15000 });
  }
}

(async () => {
  const config = fs.readFileSync(configFile, 'utf8');
  const created = await api('POST', `plan?planName=${encodeURIComponent(plan)}&variant=${encodeURIComponent(variantJson)}`, config);
  console.log('plan', created.id);
  const browser = await chromium.launch(CHROMIUM ? { executablePath: CHROMIUM } : {});
  const results = [];
  for (const module of created.modules) {
    if (only && !module.testModule.includes(only)) continue;
    // A fresh browser for each module: each test starts with no Heimdall session, as the suite expects.
    // The test browser accepts the development certificates, which name neither acme.localhost nor the suite host.
    // Local tooling only. Heimdall and the suite still check TLS on their own calls.
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const variant = module.variant ? `&variant=${encodeURIComponent(JSON.stringify(module.variant))}` : '';
    const test = await api('POST', `runner?test=${encodeURIComponent(module.testModule)}&plan=${created.id}${variant}`);
    const visited = new Set();
    const uploaded = new Set();
    let info;
    for (let i = 0; i < 150; i++) {
      info = await api('GET', `info/${test.id}`);
      if (['FINISHED', 'INTERRUPTED'].includes(info.status)) break;
      if (info.status === 'WAITING') {
        const b = await api('GET', `runner/browser/${test.id}`);
        for (const url of b.urls ?? []) {
          if (visited.has(url)) continue;
          visited.add(url);
          await api('POST', `runner/browser/${test.id}/visit?url=${encodeURIComponent(url)}`);
          await visit(context, url);
        }

        // A WAITING test with nothing left to visit waits for a screenshot (its placeholder in the log).
        if (i % 5 === 4 && lastScreenshot) {
          const log = await api('GET', `log/${test.id}`);
          for (const entry of log.filter((e) => e.upload && !uploaded.has(e.upload))) {
            uploaded.add(entry.upload);
            await fetch(SUITE + `log/${test.id}/images/${entry.upload}`, { method: 'POST', body: lastScreenshot, headers: { 'content-type': 'text/plain' } });
          }
        }
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    let failures = [];
    if (info.result !== 'PASSED') {
      const log = await api('GET', `log/${test.id}`);
      failures = log
        .filter((e) => ['FAILURE', 'WARNING'].includes(e.result))
        .map((e) => `${e.result}: ${e.src}: ${e.msg}`)
        .slice(0, 4);
    }
    await context.close();
    results.push({ module: module.testModule, status: info.status, result: info.result, failures });
    console.log(`${info.result ?? info.status}\t${module.testModule}`);
    for (const f of failures) console.log('    ' + f.slice(0, 260));
  }
  fs.writeFileSync(`${process.env.OUT ?? '.'}/results-${plan}.json`, JSON.stringify(results, null, 2));
  await browser.close();
})().catch((e) => {
  console.error('FAILED', e.message);
  process.exit(1);
});
