document.addEventListener("DOMContentLoaded", () => {
  const passwordInput = document.getElementById("reg-password");
  const checklist = document.getElementById("password-policy-checklist");

  if (passwordInput && checklist) {
    const updateRule = (ruleName, passed) => {
      const item = checklist.querySelector(`[data-rule="${ruleName}"]`);
      if (!item) return;
      item.classList.toggle("text-emerald-600", passed);
      item.classList.toggle("font-medium", passed);
      item.classList.toggle("text-slate-500", !passed);
    };

    passwordInput.addEventListener("input", () => {
      const val = passwordInput.value || "";
      updateRule("length", val.length >= 12);
      updateRule("upper", /[A-Z]/.test(val));
      updateRule("lower", /[a-z]/.test(val));
      updateRule("digit", /\d/.test(val));
      updateRule("special", /[!@#$%^&*()_+\-=[\]{}|;:',.<>?/~`"\\]/.test(val));
      updateRule("nospace", val.length > 0 && !/\s/.test(val));
    });
  }

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });
});
