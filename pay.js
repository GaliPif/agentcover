// Adds PayPal buttons to every [data-pay] element once PAYPAL_ME is set. No card data here.
(() => {
  const name = window.PAYPAL_ME;
  if (!/^[A-Za-z0-9]{1,20}$/.test(name || "")) return;
  for (const box of document.querySelectorAll("[data-pay]")) {
    const a = document.createElement("a");
    a.className = "btn";
    a.href = `https://paypal.me/${name}/${Number(box.dataset.pay)}USD`;
    a.target = "_blank";
    a.rel = "noopener";
    a.textContent = box.dataset.label;
    const p = document.createElement("p");
    p.textContent = box.dataset.note;
    box.replaceChildren(a, p);
  }
  for (const el of document.querySelectorAll("[data-closed]")) el.textContent = el.dataset.open;
})();
