/* Light / dark toggle, remembered per browser. Same behaviour as the
   final-year dashboard. Loaded as a static file so it works under a strict CSP. */
(function () {
  var KEY = "ui-theme";
  var root = document.documentElement;
  function read() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function save(v) { try { localStorage.setItem(KEY, v); } catch (e) { /* storage blocked */ } }
  function apply(v) { if (v === "dark") root.setAttribute("data-theme", "dark"); else root.removeAttribute("data-theme"); }
  var saved = read();
  apply(saved || (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
      b.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        apply(next); save(next);
      });
    });
    // clickable table rows (no inline handlers, so a strict CSP is fine)
    document.querySelectorAll("tr[data-href]").forEach(function (tr) {
      tr.addEventListener("click", function (e) { if (!e.target.closest("a")) location.href = tr.getAttribute("data-href"); });
    });
    // show the chosen file name inside drop zones
    document.querySelectorAll(".drop input[type=file]").forEach(function (inp) {
      var label = inp.closest(".drop").querySelector(".fname");
      var zone = inp.closest(".drop");
      inp.addEventListener("change", function () {
        if (label) label.textContent = inp.files && inp.files.length ? inp.files[0].name : "";
      });
      ["dragenter", "dragover"].forEach(function (e) { zone.addEventListener(e, function () { zone.classList.add("over"); }); });
      ["dragleave", "drop"].forEach(function (e) { zone.addEventListener(e, function () { zone.classList.remove("over"); }); });
    });
  });
})();
