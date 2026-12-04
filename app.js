(function () {
  "use strict";

  /* ---------- вход / регистрация: переключение вкладок без перезагрузки ---------- */
  var auth = document.querySelector("[data-auth]");
  if (auth) {
    var tabs = auth.querySelectorAll("[data-tab]");
    var forms = { login: document.getElementById("form-login"), register: document.getElementById("form-register") };
    var paths = { login: "/login", register: "/register" };

    var show = function (name, focus) {
      Object.keys(forms).forEach(function (k) { forms[k].hidden = k !== name; });
      tabs.forEach(function (t) { t.setAttribute("aria-selected", String(t.dataset.tab === name)); });
      document.title = (name === "register" ? "Регистрация" : "Вход") + ": InsomGuard";
      history.replaceState(null, "", paths[name]);
      var err = auth.querySelector(".errors");
      if (err) err.remove();
      if (focus) forms[name].querySelector("input:not([type=hidden])").focus();
    };

    tabs.forEach(function (t) {
      t.addEventListener("click", function (e) { e.preventDefault(); show(t.dataset.tab, true); });
    });
    auth.querySelectorAll("[data-tab-link]").forEach(function (a) {
      a.addEventListener("click", function (e) { e.preventDefault(); show(a.dataset.tabLink, true); });
    });

    /* повтор пароля: подсказка, пока пароли не совпадают */
    var p1 = document.getElementById("r-pass");
    var p2 = document.getElementById("r-pass2");
    var check = function () {
      p2.setCustomValidity(p2.value && p1.value !== p2.value ? "Пароли не совпадают" : "");
    };
    p1.addEventListener("input", check);
    p2.addEventListener("input", check);
  }

  /* ---------- показать / скрыть пароль ---------- */
  document.querySelectorAll("[data-toggle]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.dataset.toggle);
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Скрыть" : "Показать";
      btn.setAttribute("aria-label", show ? "Скрыть пароль" : "Показать пароль");
    });
  });

  /* ---------- личный кабинет: фильтр и поиск серверов ---------- */
  var grid = document.getElementById("srv-grid");
  if (grid) {
    var cards = Array.prototype.slice.call(grid.querySelectorAll(".srv"));
    var buttons = document.querySelectorAll("[data-filter]");
    var search = document.getElementById("srv-search");
    var empty = document.getElementById("srv-empty");
    var filter = "all";

    var apply = function () {
      var q = search.value.trim().toLowerCase();
      var visible = 0;
      cards.forEach(function (c) {
        var okFilter = filter === "all" || (filter === "bot" ? c.dataset.bot === "1" : c.dataset.bot === "0");
        var okName = !q || c.dataset.name.indexOf(q) !== -1;
        c.hidden = !(okFilter && okName);
        if (!c.hidden) visible += 1;
      });
      empty.hidden = visible !== 0;
    };

    buttons.forEach(function (b) {
      b.addEventListener("click", function () {
        filter = b.dataset.filter;
        buttons.forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        apply();
      });
    });
    search.addEventListener("input", apply);
  }
})();
