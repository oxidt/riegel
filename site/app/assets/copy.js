// Copy buttons on highlighted code blocks rendered from Markdown.
document.addEventListener("click", async (event) => {
    const button = event.target.closest(".code .copy");
    if (!button) return;
    await navigator.clipboard.writeText(button.nextElementSibling.innerText);
    button.textContent = "Copied";
    setTimeout(() => (button.textContent = "Copy"), 1500);
});
