import { expect, mock, test } from "bun:test";
import { runInNewContext } from "node:vm";

const popup = new Bun.Transpiler({ loader: "ts" }).transformSync(await Bun.file(`${import.meta.dir}/../src/popup.ts`).text());

async function openPopup(listReply: unknown) {
  type Node = { textContent: string; onclick?: () => void };
  const children: Node[] = [];
  const app = {
    replaceChildren: (...nodes: Node[]) => children.splice(0, children.length, ...nodes),
    append: (node: Node) => children.push(node),
    querySelector: () => null,
  };
  const runtime = {
    onMessage: { addListener() {} },
    reload: mock(() => {}),
    sendMessage: ({ cmd }: { cmd: string }) => cmd === "status"
      ? { ok: true, result: { vault_exists: true, unlocked: true, vault: "Test" } }
      : listReply,
  };
  await runInNewContext(popup, {
    URL,
    document: {
      getElementById: () => app,
      createElement: () => ({
        textContent: "",
        append(...nodes: unknown[]) { this.textContent += nodes.filter(node => typeof node === "string").join(""); },
      }),
    },
    chrome: { runtime, tabs: { query: () => [{ id: 1, url: "https://example.com/" }] } },
  });
  return { children, reload: runtime.reload };
}

test("an older worker acknowledges login_list without a result", async () => {
  const { children, reload } = await openPopup({ ok: true });
  expect(children.map(node => node.textContent)).toContain("Reload extension");
  expect(reload).not.toHaveBeenCalled();
  children.find(node => node.textContent === "Reload extension")!.onclick!();
  expect(reload).toHaveBeenCalledTimes(1);
});

test("an empty login list still allows adding a login", async () => {
  const { children } = await openPopup({ ok: true, result: { matches: [], revision: "v1" } });
  expect(children.map(node => node.textContent)).toContain("New login");
});
