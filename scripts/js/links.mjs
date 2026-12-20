import { readFileSync, statSync } from "node:fs";
import { resolve, dirname, relative, isAbsolute } from "node:path";
import MarkdownIt from "markdown-it";
import GithubSlugger from "github-slugger";

const md = new MarkdownIt({ html: true });
const cache = new Map();
function inspect(file) {
	if (cache.has(file)) return cache.get(file);
	const targets = [],
		anchors = new Set(),
		slugger = new GithubSlugger();
	const tokens = md.parse(readFileSync(file, "utf8"), {});
	for (const [index, token] of tokens.entries()) {
		if (token.type === "heading_open") {
			const title = tokens[index + 1].children
				.map((part) => (part.type === "html_inline" ? "" : part.content))
				.join("");
			anchors.add(slugger.slug(title));
		}
		for (const node of [token, ...(token.children ?? [])]) {
			if (node.type === "link_open") targets.push(node.attrGet("href"));
			if (node.type === "image") targets.push(node.attrGet("src"));
			if (node.type.startsWith("html_")) {
				for (const [, url] of node.content.matchAll(
					/(?:href|src)=["']([^"']+)["']/g,
				))
					targets.push(url);
			}
		}
	}
	const found = { targets, anchors };
	cache.set(file, found);
	return found;
}
let checked = 0;
const inputs = process.argv.slice(2);
if (!inputs.length) throw Error("no Markdown inputs");
for (const input of inputs) {
	const source = resolve(input);
	for (const url of inspect(source).targets) {
		if (/^(?:https?:|mailto:)/.test(url)) continue;
		const [name, frag] = url.split("#");
		const file = name
			? resolve(dirname(source), decodeURIComponent(name))
			: source;
		const path = relative(process.cwd(), file);
		if (
			isAbsolute(name) ||
			path === ".." ||
			path.startsWith("../") ||
			!statSync(file, { throwIfNoEntry: false })?.isFile() ||
			(frag &&
				file.endsWith(".md") &&
				!inspect(file).anchors.has(decodeURIComponent(frag)))
		) {
			console.error(input, "broken reference", url);
			process.exitCode = 1;
		}
		checked++;
	}
}
console.log("Local links and anchors checked", checked);
