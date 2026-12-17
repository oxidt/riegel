// Runs inside the page (top frame only). Must be self-contained: the popup
// path injects it via `executeScript`, which serializes the function.
//
// Fills the form around `anchor` (the field the user clicked), or around the
// focused field, falling back to the first usable password field.
export function fillForm(username: string, password: string, anchor?: HTMLInputElement | null) {
  const usable = (el: HTMLInputElement) => el.offsetParent !== null && !el.disabled && !el.readOnly;
  const focused = document.activeElement instanceof HTMLInputElement ? document.activeElement : null;
  const start = anchor ?? focused;
  const set = (el: HTMLInputElement, value: string) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    setter.call(el, value); // bypass framework-controlled inputs (React etc.)
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const firstUsable = (scope: ParentNode, selector: string) =>
    [...scope.querySelectorAll<HTMLInputElement>(selector)].find(usable);

  const pwSelector = 'input[type="password"]';
  const userSelector = 'input[autocomplete="username"], input[type="email"], input[type="text"], input:not([type])';
  const pw =
    start?.type === "password" && usable(start) ? start : firstUsable(start?.form ?? document, pwSelector);
  const scope: ParentNode = start?.form ?? pw?.form ?? document;
  const user =
    start && start.type !== "password" && usable(start) ? start : firstUsable(scope, userSelector);
  // An empty stored value must not wipe what the user already typed.
  if (user && username) set(user, username);
  if (pw && password) set(pw, password);
}

// Runs inside the page, self-contained like `fillForm`. Fills a one-time
// code into `anchor`, the focused field or the page's code field; sites that
// use one box per digit get one digit per box.
export function fillOtp(code: string, anchor?: HTMLInputElement | null) {
  const usable = (el: HTMLInputElement) => el.offsetParent !== null && !el.disabled && !el.readOnly;
  const set = (el: HTMLInputElement, value: string) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const focused = document.activeElement instanceof HTMLInputElement ? document.activeElement : null;
  const start =
    anchor ??
    focused ??
    [...document.querySelectorAll<HTMLInputElement>('input[autocomplete="one-time-code"], input[inputmode="numeric"]')].find(usable);
  if (!start) return;
  if (start.maxLength === 1) {
    const boxes = [...(start.form ?? document).querySelectorAll<HTMLInputElement>("input")].filter(
      (i) => i.maxLength === 1 && usable(i),
    );
    const from = Math.max(0, boxes.indexOf(start));
    [...code].forEach((digit, i) => boxes[from + i] && set(boxes[from + i], digit));
    return;
  }
  set(start, code);
}
