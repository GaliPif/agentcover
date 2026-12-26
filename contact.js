// Fills every [data-mail] element once CONTACT_EMAIL is set in config.js.
(() => {
  const mail = window.CONTACT_EMAIL;
  if (!/^[^\s@?&#<>"]+@[^\s@?&#<>"]+\.[A-Za-z]{2,}$/.test(mail || "")) return;
  for (const box of document.querySelectorAll("[data-mail]")) {
    const a = document.createElement("a");
    a.href = `mailto:${mail}?subject=${encodeURIComponent("[" + box.dataset.mail + "]")}`;
    a.textContent = mail;
    box.replaceChildren("Or email us: ", a, ". Do not send secrets or config files.");
  }
})();
