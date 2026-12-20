import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
const { chromium, firefox, webkit } = createRequire(
	new URL("../../scripts/js/package.json", import.meta.url),
)("playwright-core");
const cases = JSON.parse(readFileSync(0, "utf8"));
const expected = JSON.parse(
	readFileSync("tests/fixtures/history.json", "utf8"),
);
const doc = (name) => pathToFileURL(resolve("docs", name)).href;

function registers(text) {
	return text
		.trim()
		.split(/[\s|]+/)
		.map((field) => {
			const [key, value] = field.split("=");
			return [key.toLowerCase(), BigInt(value)];
		})
		.sort(([a], [b]) => a.localeCompare(b));
}

async function preview(page) {
	await page.goto(doc("ui-preview.ko.html"));
	let count = 0;
	for (const dark of [false, true]) {
		if (dark) await page.click("#theme");
		for (const row of cases) {
			await page.selectOption(
				"#arch",
				row.language_id.startsWith("x86") ? "x64" : "a64",
			);
			await page.selectOption("#scenario", row.case);
			const addr = (await page.locator("#jumpPc").innerText()).match(
				/0x[0-9a-f]+/i,
			);
			assert(addr, row.case);
			assert.equal(BigInt(addr[0]), BigInt(row.final_pc), row.case);
			assert.equal(
				Number.parseInt(await page.locator("#count").innerText(), 10),
				Number(row.completed_instructions),
				row.case,
			);
			if (row.stop_reason === "missing_input")
				assert.match(await page.locator("#state").innerText(), /입력 필요/);
			const bytes = await page.locator("#codeRows .bytes").allTextContents();
			assert.equal(
				bytes.join("").replaceAll(" ", "").toLowerCase(),
				row.code_bytes.slice(2),
				row.case,
			);
			if (!(await page.isVisible("#inputs"))) await page.click("#openInputs");
			assert.deepEqual(
				registers(await page.locator("#seeds").textContent()),
				registers(row.register_seeds),
				row.case,
			);
			await page.click("#closeInputs");
			count++;
		}
	}
	assert.equal(count, 36);
	await page.selectOption("#scenario", "zeroMissing");
	if (!(await page.isVisible("#inputs"))) await page.click("#openInputs");
	await page.fill("#inputValue", "2");
	await page.press("#inputValue", "Enter");
	assert(await page.isVisible("#inputError"));
	await page.click("#closeInputs");
	await page.click("#change");
	assert(await page.isVisible("#obsolete"));
	await page.click("#reload");
	await page.selectOption("#scenario", "taken");
	await page.click("#reset");
	await page.click("#step");
	await page.click("#hideInspector");
	assert(!(await page.isVisible("#inspector")));
	await page.click("#openInspector");
	assert(await page.isVisible("#inspector"));
	const popup = page.waitForEvent("popup");
	await page.click("#detach");
	const child = await popup;
	await child.locator("#detach").waitFor({ state: "visible" });
	assert.equal(await page.locator("#inspector").count(), 0);
	const closed = child.waitForEvent("close");
	try {
		await child.click("#detach");
	} catch (error) {
		if (
			!error.message.includes("Target page, context or browser has been closed")
		)
			throw error;
	}
	await closed;
	await page.locator("#inspector").waitFor({ state: "visible" });
	assert.equal(await page.locator("#detach").textContent(), "창 분리");
	return count;
}

async function historyView(p) {
	await p.goto(doc("ui-run-history.ko.html"));
	let checks = 0;
	const errors = [];
	const visible = async () => p.locator("details[open]").count();
	const current = p.locator("#run-17");
	assert.equal(await p.locator("details").count(), 4);
	assert.equal(await visible(), 1);
	assert.equal(await current.locator(".pair").count(), 1);
	assert.equal(await current.locator(".now").innerText(), "0x0000000011223344");
	assert.equal(await current.locator(".pc").innerText(), "0x401008");
	await current.locator('button[data-scope="all"]').click();
	assert.equal(await current.locator(".pair").count(), 3);
	await current.locator('button[data-scope="changed"]').click();
	assert.equal(await current.locator(".pair").count(), 1);
	await p.locator("#run-16 summary").focus();
	await p.keyboard.press("Enter");
	assert.equal(await visible(), 2);
	await p.keyboard.press("Space");
	assert.equal(await visible(), 1);
	await current.locator("button.primary").click();
	assert(await p.locator("dialog").isVisible());
	assert((await p.locator("#selected").innerText()).includes("0x401004"));
	await p.click('button[data-step="0"]');
	assert((await p.locator("#selected").innerText()).includes("str w0"));
	await p.keyboard.press("Escape");
	assert(!(await p.locator("dialog").isVisible()));
	assert.equal(await current.locator(".pc").innerText(), "0x401008");
	await p.click("#expand");
	assert.equal(await visible(), 4);
	const out = [];
	for (const id of [17, 16, 15, 14]) {
		const item = p.locator("#run-" + id);
		await item.locator(".copy").click();
		const json = JSON.parse(await p.evaluate(() => window.lastCopied));
		assert.equal(json.run_id, id);
		assert.equal(json.confirmed, json.steps.length);
		assert.match(json.next_pc, /^0x[0-9a-f]{16}$/);
		assert.equal(json.limit_hit, null);
		assert.equal(json.mapped_bytes, null);
		if (id === 15) assert.equal(json.diagnostic.reason, "missing_input");
		if (id === 14) assert.equal(json.diagnostic.reason, "semantic_mismatch");
		if (id < 16) {
			assert.equal(json.confirmed, 0);
			assert.equal(await item.locator(".now").count(), 0);
		}
		out.push(json);
	}
	assert.deepEqual(out, expected);
	await p.evaluate(() => {
		window.copyDisabled = true;
	});
	await current.locator(".copy").click();
	assert.equal(JSON.parse(await p.locator("#export").innerText()).run_id, 17);
	await p.click("#close");
	await p.click("#fold");
	assert.equal(await visible(), 0);
	await p.click("#expand");

	for (const mode of [0, 1]) {
		if (mode) await p.click("#theme");
		assert.equal(
			await p.locator("html").getAttribute("data-theme"),
			mode ? "light" : "dark",
		);
		for (const width of [320, 360, 390, 480, 640, 680, 720, 810, 946, 1280]) {
			for (const scale of [100, 150]) {
				await p.setViewportSize({ width, height: 820 });
				const over = await p.evaluate((scale) => {
					document.documentElement.style.fontSize = scale + "%";
					const overflow = [
						...document.querySelectorAll(
							"body,main,header,summary,footer,.pair,.inside,dl,.raw,.switch",
						),
					]
						.filter((el) => el.scrollWidth > el.clientWidth + 2)
						.map((el) => [
							el.className || el.tagName,
							el.scrollWidth - el.clientWidth,
						]);
					return overflow;
				}, scale);
				if (over.length) errors.push([width, scale, over]);
				checks++;
			}
		}
	}

	assert.equal(checks, 40);
	assert.deepEqual(errors, []);
	return { layouts: checks, exports: out.length };
}

for (const [name, driver] of Object.entries({ chromium, firefox, webkit })) {
	const engine = await driver.launch({ headless: true });
	try {
		const unexpected = [];
		const context = await engine.newContext({
			offline: true,
			viewport: { width: 1280, height: 840 },
		});
		context.setDefaultTimeout(10000);
		context.on("request", (r) => {
			if (/^https?:/.test(r.url())) unexpected.push(r.url());
		});
		context.on("page", (p) =>
			p.on("pageerror", (e) => unexpected.push(e.message)),
		);
		const views = await preview(await context.newPage());
		await context.addInitScript(() => {
			Object.defineProperty(navigator, "clipboard", {
				configurable: true,
				value: {
					writeText: async (data) => {
						if (window.copyDisabled) throw Error("denied");
						window.lastCopied = data;
					},
				},
			});
		});
		const history = await historyView(await context.newPage());
		assert.deepEqual(unexpected, []);
		console.log(
			JSON.stringify({
				browser: name,
				version: engine.version(),
				views,
				...history,
			}),
		);
	} finally {
		await engine.close();
	}
}
