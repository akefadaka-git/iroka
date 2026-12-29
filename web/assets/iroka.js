(() => {
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());

  const toggle = document.getElementById("language-toggle");
  if (toggle) {
    toggle.addEventListener("click", () => {
      const isAmharic = document.documentElement.lang === "am";
      document.documentElement.lang = isAmharic ? "en" : "am";
      toggle.textContent = isAmharic ? "አማ" : "EN";
      // The public site is English-first in this foundation. Do not imply a
      // translated page until reviewed Amharic content is available.
      toggle.setAttribute("aria-label", isAmharic ? "Switch to Amharic" : "Amharic translation is being prepared");
      const notice = document.getElementById("language-notice");
      if (notice) notice.hidden = false;
    });
  }
})();
