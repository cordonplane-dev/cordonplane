import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { Children, createElement, isValidElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

const require = createRequire(import.meta.url);

function loadProduct() {
  const extensions = Object.getOwnPropertyDescriptors(require.extensions);
  try {
    require.extensions[".css"] = () => {};
    require.extensions[".tsx"] = (module, filename) => {
      const { outputText } = ts.transpileModule(readFileSync(filename, "utf8"), {
        fileName: filename,
        compilerOptions: {
          jsx: ts.JsxEmit.ReactJSX,
          module: ts.ModuleKind.CommonJS,
          target: ts.ScriptTarget.ES2022,
          esModuleInterop: true,
        },
      });
      module._compile(outputText, filename);
    };
    Object.defineProperty(require.extensions, ".ts", {
      value: require.extensions[".tsx"], configurable: true, enumerable: true,
    });
    return {
      Product: require("../src/app/product/page.tsx").default,
      Trace: require("../src/app/product/preview.tsx").Trace,
    };
  } finally {
    for (const ext of [".css", ".tsx", ".ts"]) {
      if (extensions[ext]) Object.defineProperty(require.extensions, ext, extensions[ext]);
      else delete require.extensions[ext];
    }
  }
}

const { Product, Trace } = loadProduct();

test("product renders offline with a coming-soon walkthrough and console link", () => {
  const html = renderToStaticMarkup(createElement(Product));
  assert.match(html, /3-minute walkthrough video coming soon/);
  assert.doesNotMatch(html, /<iframe/);
  assert.match(html, /href="\/">Open console/);
  assert.match(html, /Static synthetic preview — no live gateway call is made\./);
  assert.match(html, /&lt;EMAIL_ADDRESS&gt;/);
});

function buttons(element) {
  if (!isValidElement(element)) return [];
  if (element.type === "button") return [element];
  return Children.toArray(element.props.children).flatMap(buttons);
}

test("scenario clicks select the matching request, decision, output and audit", () => {
  let index = 0;
  const render = () => Trace({ index, select: (next) => { index = next; } });
  const cases = [
    [1, 403, "run_readonly_sql", "Write blocked", "upstream skipped"],
    [2, 202, "send_external_webhook", "Waiting for a reviewer", "hitl_hold"],
    [3, 429, "get_customer_profile", "Request window exhausted", "rate limit"],
    [0, 200, "get_customer_profile", "EMAIL_ADDRESS", "2 fields masked"],
  ];
  for (const [next, status, tool, output, audit] of cases) {
    const button = buttons(render()).find(b => Children.toArray(b.props.children)[0].props.children === status);
    button.props.onClick();
    assert.equal(index, next);
    const view = render();
    assert.equal(buttons(view).filter(b => b.props["aria-pressed"]).length, 1);
    const html = renderToStaticMarkup(view);
    for (const text of [`HTTP ${status}`, tool, output, audit]) {
      assert.ok(html.includes(text), text);
    }
  }
});
