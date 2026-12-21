import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const BASE_URL = process.env.BASE_URL || 'http://127.0.0.1:8080';
const SUITE_TIMEOUT_MS = 45000;
const startTime = Date.now();

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

async function runSmokeTests() {
  console.log(`Starting NetCheck CI Playwright Smoke Tests on ${BASE_URL}...`);
  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
  });

  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 }
    });
    const page = await context.newPage();

    // -------------------------------------------------------------------------
    // Scenario 1: Console Clean
    // -------------------------------------------------------------------------
    console.log('[Scenario 1] Verifying clean console and zero runtime exceptions...');
    const consoleErrors = [];
    const pageErrors = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });

    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });

    // Leave offline-safe Go API endpoints (/api/healthz, /api/headers, /api/ip) unmocked
    // so PR CI exercises real browser -> Go HTTP wire contracts.
    // Only intercept external third-party dual-stack hosts to keep smoke deterministic offline.
    await page.route(/^https:\/\/ipv4\.icanhazip\.com(\/|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: '203.0.113.10\n'
      });
    });

    await page.route(/^https:\/\/ipv6\.icanhazip\.com(\/|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: '2001:db8::10\n'
      });
    });

    await page.route(/^https:\/\/api4\.ipify\.org(\/|\?|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ip: '203.0.113.10' })
      });
    });

    await page.route(/^https:\/\/api6\.ipify\.org(\/|\?|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ip: '2001:db8::10' })
      });
    });

    await page.route(/\/api\/ip-lookup(\/|\?|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ip: '127.0.0.1',
          city: 'Localhost',
          country: 'Mockland',
          org: 'AS0 Local Test',
          asn: 0
        })
      });
    });

    const response = await page.goto(BASE_URL, { waitUntil: 'domcontentloaded' });
    assert(response && response.status() === 200, `Page load failed with status ${response ? response.status() : 'null'}`);

    // Wait for initial scripts to mount
    await page.locator('main#main').waitFor({ state: 'visible' });

    assert(consoleErrors.length === 0, `Unexpected console errors: ${consoleErrors.join(', ')}`);
    assert(pageErrors.length === 0, `Unexpected page exceptions: ${pageErrors.join(', ')}`);
    console.log('  PASS: Console clean with 0 errors.');

    // -------------------------------------------------------------------------
    // Scenario 2: Theme Switch
    // -------------------------------------------------------------------------
    console.log('[Scenario 2] Verifying theme switch and localStorage persistence...');
    const initialTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    assert(initialTheme === 'dark' || initialTheme === 'light', `Initial theme invalid: ${initialTheme}`);

    const targetTheme = initialTheme === 'dark' ? 'light' : 'dark';
    await page.locator('#theme-toggle').click();

    const updatedTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    assert(updatedTheme === targetTheme, `Expected theme ${targetTheme}, got ${updatedTheme}`);

    const storedTheme = await page.evaluate(() => localStorage.getItem('nc.theme.v1'));
    assert(storedTheme === targetTheme, `Expected localStorage to persist ${targetTheme}, got ${storedTheme}`);

    // Toggle back
    await page.locator('#theme-toggle').click();
    const restoredTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    assert(restoredTheme === initialTheme, `Expected theme restored to ${initialTheme}, got ${restoredTheme}`);
    console.log('  PASS: Theme toggling and state persistence verified.');

    // -------------------------------------------------------------------------
    // Scenario 3: Token Modal on Mobile Viewport Without Button Occlusion
    // -------------------------------------------------------------------------
    console.log('[Scenario 3] Verifying token modal geometry on mobile viewport (375x667)...');
    await page.setViewportSize({ width: 375, height: 667 });

    await page.locator('#token-btn').click();
    await page.locator('#token-dialog[open]').waitFor({ state: 'visible' });

    const buttonsToCheck = ['#token-clear-btn', '#token-save-btn', '[data-token-close]'];
    for (const selector of buttonsToCheck) {
      const btn = page.locator(selector);
      await btn.waitFor({ state: 'visible' });
      const box = await btn.boundingBox();
      assert(box !== null, `Button ${selector} must have bounding box`);
      assert(box.x >= 0 && box.x + box.width <= 375, `Button ${selector} out of horizontal bounds: ${JSON.stringify(box)}`);
      assert(box.y >= 0 && box.y + box.height <= 667, `Button ${selector} out of vertical bounds: ${JSON.stringify(box)}`);
      assert(box.width > 0 && box.height > 0, `Button ${selector} has zero dimensions`);
    }

    // Close token dialog
    await page.locator('[data-token-close]').click();
    await page.locator('#token-dialog[open]').waitFor({ state: 'hidden' });

    // Reset viewport to desktop
    await page.setViewportSize({ width: 1280, height: 800 });
    console.log('  PASS: Token dialog centered and actions fully visible on mobile viewport.');

    // -------------------------------------------------------------------------
    // Scenario 4: Keyboard Navigation + Abort Controller
    // -------------------------------------------------------------------------
    console.log('[Scenario 4] Verifying keyboard navigation and probe abort controller...');
    await page.locator('#tab-dns').click();

    let abortResolver;
    const abortPromise = new Promise((resolve) => {
      abortResolver = resolve;
    });

    await page.route('**/api/dns', async (route) => {
      await abortPromise;
      await route.abort().catch(() => {});
    });

    await page.locator('#dns-host').fill('abort-test.example.com');
    await page.locator('#dns-host').focus();
    await page.keyboard.press('Enter');

    // Await loading indicator
    await page.locator('.loading').waitFor({ state: 'visible' });

    // Send Escape to abort probe
    await page.keyboard.press('Escape');

    // Verify operator cancellation message in results
    const cancelledLocator = page.locator('[data-result-body]').filter({ hasText: 'Probe cancelled by operator.' });
    await cancelledLocator.waitFor({ state: 'visible', timeout: 5000 });

    abortResolver();
    await page.unroute('**/api/dns');
    console.log('  PASS: Enter executes probe and Escape cancels active probe via AbortController.');

    // -------------------------------------------------------------------------
    // Scenario 5: Mock API Rendering (< 45s execution)
    // -------------------------------------------------------------------------
    console.log('[Scenario 5] Verifying mock API rendering in results container...');
    // Allow debounce threshold (120ms) to pass
    await page.waitForTimeout(200);

    await page.route('**/api/dns', async (route) => {
      console.log('  [Route] Handling mock /api/dns request...');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          records: ['198.51.100.222', '2001:db8::222'],
          ttl: 300,
          resolver: '127.0.0.1:53'
        })
      });
    });

    await page.locator('#tab-dns').click();
    await page.locator('#dns-host').fill('mock-render.example.com');
    await page.locator('#dns-host').focus();
    await page.keyboard.press('Enter');

    const resultCard = page.locator('[data-result-body]').filter({ hasText: '198.51.100.222' });
    await resultCard.waitFor({ state: 'visible', timeout: 5000 });

    const resultText = await page.locator('[data-result-body]').textContent();
    assert(resultText.includes('198.51.100.222'), `Result body missing expected IPv4: ${resultText}`);
    assert(resultText.includes('2001:db8::222'), `Result body missing expected IPv6: ${resultText}`);
    console.log('  PASS: Mock DNS telemetry rendered correctly.');




    // -------------------------------------------------------------------------
    // Scenario 6: Rapid-click lock (one probe, button disabled while running)
    // -------------------------------------------------------------------------
    console.log('[Scenario 6] Verifying rapid Run clicks create exactly one probe...');
    await page.unroute('**/api/dns');
    let dnsHits = 0;
    await page.route('**/api/dns', async (route) => {
      dnsHits += 1;
      await new Promise((r) => setTimeout(r, 2000));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ records: ['198.51.100.99'], ttl: 60, resolver: '127.0.0.1:53' })
      }).catch(() => {});
    });
    await page.locator('#tab-dns').click();
    await page.locator('#dns-host').fill('rapid-click.example.com');
    await page.locator('#dns-host').focus();
    await page.waitForTimeout(150); // clear Scenario 5's 120ms form submit debounce
    await page.keyboard.press('Enter');
    const runBtn = page.locator('#panel-dns .run-btn');
    await page.locator('#panel-dns .run-btn[disabled]').waitFor({ state: 'attached', timeout: 5000 });
    // Resubmit attempts while running: Enter, force-click, requestSubmit.
    await page.keyboard.press('Enter');
    await runBtn.click({ force: true }).catch(() => {});
    await page.evaluate(() => document.querySelector('#panel-dns form')?.requestSubmit());
    await page.locator('[data-result-body]').filter({ hasText: '198.51.100.99' }).waitFor({ state: 'visible', timeout: 8000 });
    assert(dnsHits === 1, `Rapid clicks created ${dnsHits} DNS probes, expected exactly 1`);
    await page.locator('#panel-dns .run-btn:not([disabled])').waitFor({ state: 'attached', timeout: 5000 });
    await page.unroute('**/api/dns');
    console.log('  PASS: Rapid clicks locked to one probe, Run re-enabled after completion.');

    // -------------------------------------------------------------------------
    // Scenario 7: Share link populate-only + scrub
    // -------------------------------------------------------------------------
    console.log('[Scenario 7] Verifying share link populates without auto-run...');
    let probeHits = [];
    const countProbe = (req) => {
      const p = new URL(req.url()).pathname;
      if (p.startsWith('/api/') && !['/api/healthz', '/api/ip', '/api/headers', '/api/ip-lookup'].includes(p)) probeHits.push(p);
    };
    page.on('request', countProbe);
    await page.goto(`${BASE_URL}/?tool=ssl&host=example.com:8443&port=443&junk=secret`, { waitUntil: 'domcontentloaded' });
    await page.locator('#ssl-host').waitFor({ state: 'attached' });
    await page.waitForTimeout(1200);
    assert(probeHits.length === 0, `Share link auto-ran ${probeHits.length} probe(s) (${probeHits.join(', ')}), expected 0`);
    assert((await page.locator('#ssl-host').inputValue()) === 'example.com', 'Share host not populated/split');
    assert((await page.locator('#ssl-port').inputValue()) === '8443', 'Embedded share port did not win/sync to 8443');
    assert(!page.url().includes('junk') && !page.url().includes('secret'), `Share URL not scrubbed: ${page.url()}`);
    page.off('request', countProbe);
    console.log('  PASS: Share link populate-only, embedded port synced, URL scrubbed.');


    // -------------------------------------------------------------------------
    // Scenario 8: Cross-tool stranded Run button
    // Start DNS (delayed), tab-switch to Ping (aborts DNS), run Ping to
    // completion; DNS Run button must not stay disabled.
    // -------------------------------------------------------------------------
    console.log('[Scenario 8] Verifying cross-tool abort does not strand Run buttons...');
    await page.route('**/api/dns', async (route) => {
      await new Promise((r) => setTimeout(r, 3000));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ records: ['198.51.100.7'], ttl: 60, resolver: '127.0.0.1:53' })
      }).catch(() => {});
    });
    await page.route('**/api/ping', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ packets_sent: 4, packets_recv: 4, loss_pct: 0, min: 1, avg: 2, max: 3 })
      }).catch(() => {});
    });
    await page.goto(BASE_URL + '/', { waitUntil: 'domcontentloaded' });
    await page.locator('#tab-dns').click();
    await page.locator('#dns-host').fill('slow.example.com');
    await page.locator('#dns-host').focus();
    await page.keyboard.press('Enter');
    await page.locator('#panel-dns .run-btn[disabled]').waitFor({ state: 'attached', timeout: 5000 });
    await page.locator('#tab-ping').click();
    await page.locator('#ping-host').fill('example.com');
    await page.locator('#ping-host').focus();
    await page.keyboard.press('Enter');
    await page.locator('[data-result-body]').filter({ hasText: 'ping example.com' }).waitFor({ state: 'visible', timeout: 8000 });
    await page.locator('#panel-ping .run-btn:not([disabled])').waitFor({ state: 'attached', timeout: 5000 });
    const dnsBtnDisabled = await page.evaluate(() => document.querySelector('#panel-dns .run-btn')?.disabled);
    assert(dnsBtnDisabled === false, 'DNS Run button stranded disabled after cross-tool abort + Ping completion');
    await page.unroute('**/api/dns');
    await page.unroute('**/api/ping');
    console.log('  PASS: Cross-tool abort frees all Run buttons.');

    // -------------------------------------------------------------------------
    // Scenario 9: Encoded-secret scrub (share link + legacy history)
    // -------------------------------------------------------------------------
    console.log('[Scenario 9] Verifying encoded secrets are scrubbed...');
    await page.goto(`${BASE_URL}/?tool=ping&host=user%253Apass%2540example.com&count=4`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(800);
    assert(!page.url().includes('pass'), `Encoded credential survived share scrub: ${page.url()}`);
    await page.evaluate(() => {
      localStorage.setItem('nc.history.v1', JSON.stringify([
        { tool: 'ping', input: 'user%40example.com?token=abc123 ×4', payload: { host: 'user%40example.com', count: '4', location: 'eu%3Fsecret' }, result: 'ok', status: 'ok', ts: Date.now() },
        { tool: 'dns', input: 'example.com%23frag A', payload: { host: 'example.com%2523frag', type: 'A' }, result: 'ok', status: 'ok', ts: Date.now() },
      ]));
    });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(800);
    const stored = await page.evaluate(() => localStorage.getItem('nc.history.v1') || '');
    assert(!stored.includes('abc123') && !stored.includes('secret') && !stored.includes('frag'), `Legacy encoded secret survived history scrub: ${stored}`);
    const histText = await page.locator('#history-list').textContent();
    assert(!histText.includes('abc123') && !histText.includes('frag'), `History UI shows encoded secret: ${histText}`);
    console.log('  PASS: Encoded secrets scrubbed from share URL and legacy history.');

    // Scenario 10: manual host:port sync, history clear, encoded field, dialog
    console.log('[Scenario 10] Verifying manual port sync + history clear...');
    await page.goto(BASE_URL + '/?tool=dns&host=user%40pass%40example.com#token', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(600);
    assert((await page.locator('#dns-host').inputValue()) === '', 'Encoded secret populated host field');
    assert(!page.url().includes('pass') && !page.url().includes('#'), `Encoded/hash not scrubbed: ${page.url()}`);
    assert(await page.evaluate(() => !document.querySelector('dialog[open]')), 'Share link popped a dialog');
    await page.locator('#tab-ssl').click();
    await page.locator('#ssl-host').fill('example.com:8443');
    assert((await page.locator('#ssl-port').inputValue()) === '8443', 'Manual host:port did not sync Port field');
    await page.locator('#ssl-host').blur();
    assert((await page.locator('#ssl-host').inputValue()) === 'example.com', 'Host not canonicalized on blur');
    await page.evaluate(() => localStorage.setItem('nc.history.v1', JSON.stringify([{tool:'ping',input:'example.com ×4',payload:{host:'example.com',count:'4'},result:'ok',status:'ok',ts:Date.now()}])));
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(600);
    await page.locator('[data-history-clear]').click();
    await page.waitForTimeout(300);
    const afterClear = await page.evaluate(() => localStorage.getItem('nc.history.v1'));
    assert(!afterClear || afterClear === '[]', `History Clear left storage: ${afterClear}`);
    assert((await page.locator('#history-list').textContent()).includes('No queries'), 'History UI not cleared');
    console.log('  PASS: Manual sync, encoded field blank, no dialog pop, history cleared.');

    // Scenario 11: Real unmocked browser -> Go API wire-contract integration
    console.log('[Scenario 11] Verifying live unmocked Go API integration...');
    // Scenarios 1-10 must have 0 console/page errors before the intentional 403 probe below.
    assert(consoleErrors.length === 0, `Console errors during scenarios 1-10: ${consoleErrors.join(' | ')}`);
    assert(pageErrors.length === 0, `Page errors during scenarios 1-10: ${pageErrors.join(' | ')}`);
    await page.locator('#tab-headers').click();
    await page.locator('#panel-headers .run-btn').click();
    await page.locator('[data-result-body]').filter({ hasText: /user-agent/i }).waitFor({ state: 'visible', timeout: 5000 });
    await page.locator('#tab-ping').click();
    await page.locator('#ping-host').fill('127.0.0.1');
    await page.locator('#panel-ping .run-btn').click();
    await page.locator('[data-result-body]').filter({ hasText: /blocked|private_blocked/i }).waitFor({ state: 'visible', timeout: 5000 });
    console.log('  PASS: Real unmocked /api/headers and /api/ping 403 private_blocked verified.');

    const unexpectedConsoleErrors = consoleErrors.filter((m) => !m.includes('status of 403 (Forbidden)'));
    assert(unexpectedConsoleErrors.length === 0, `Unexpected console errors during Scenario 11: ${unexpectedConsoleErrors.join(' | ')}`);
    assert(pageErrors.length === 0, `Page errors during suite: ${pageErrors.join(' | ')}`);

    const elapsedMs = Date.now() - startTime;
    assert(elapsedMs < SUITE_TIMEOUT_MS, `Smoke test duration exceeded budget: ${elapsedMs}ms >= ${SUITE_TIMEOUT_MS}ms`);
    console.log(`All 11 smoke scenarios passed successfully in ${elapsedMs}ms (< 45s threshold).`);
  } finally {
    await browser.close();
  }
}

runSmokeTests().catch((err) => {
  console.error('Smoke test failure:', err);
  process.exit(1);
});
