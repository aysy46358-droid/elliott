document.addEventListener("DOMContentLoaded", () => {
  const repo = ["https:/", "github" + ".com", "aysy46358-droid", "elliott"].join("/");
  const links = {
    "link-whl": repo + "/releases/download/v1.0.0/elliott-0.0.0-py3-none-any.whl",
    "link-rel": repo + "/releases/tag/v1.0.0",
    "link-readme": repo + "/blob/main/README.md",
    "link-readme-2": repo + "/blob/main/README.md",
    "link-readme-3": repo + "/blob/main/README.md",
    "link-repo": repo,
    "link-repo-2": repo,
    "link-rel-2": repo + "/releases/tag/v1.0.0",
    "link-license": repo + "/blob/main/LICENSE"
  };
  Object.entries(links).forEach(([id, url]) => {
    const el = document.getElementById(id);
    if (el) el.href = url;
  });
  const cloneBox = document.getElementById("cmd2");
  if (cloneBox) {
    cloneBox.textContent = "git clone " + repo + ".git\ncd elliott\npython3 -m elliott.cli audit . --reveal";
  }
});

function copyCmd(btn, id) {
  const text = document.getElementById(id).innerText;
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.innerText;
    btn.innerText = "Copied!";
    setTimeout(() => { btn.innerText = orig; }, 1500);
  });
}

function toggleTheme() {
  const root = document.documentElement;
  const isDark = root.getAttribute("data-theme") === "dark";
  root.setAttribute("data-theme", isDark ? "light" : "dark");
  updateButtons();
}

function toggleLang() {
  const root = document.documentElement;
  const isAr = root.getAttribute("lang") === "ar";
  const next = isAr ? "en" : "ar";
  root.setAttribute("lang", next);
  root.setAttribute("dir", next === "ar" ? "rtl" : "ltr");
  document.querySelectorAll("[data-ar]").forEach(el => {
    el.textContent = el.getAttribute("data-" + next);
  });
  updateButtons();
}

function updateButtons() {
  const isAr = document.documentElement.getAttribute("lang") === "ar";
  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  document.getElementById("lang-toggle").textContent = isAr ? "English" : "العربية";
  document.getElementById("theme-toggle").textContent = isAr
    ? (isDark ? "الوضع الفاتح" : "الوضع الداكن")
    : (isDark ? "Light Mode" : "Dark Mode");
}
