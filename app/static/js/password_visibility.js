(() => {
  document.querySelectorAll("[data-password-toggle]").forEach((button) => {
    const input = document.getElementById(button.getAttribute("aria-controls"));
    if (!input || input.type !== "password") return;

    const showIcon = button.querySelector(".password-icon-show");
    const hideIcon = button.querySelector(".password-icon-hide");

    button.addEventListener("click", () => {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      button.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
      button.setAttribute("title", reveal ? "Hide password" : "Show password");
      button.setAttribute("aria-pressed", String(reveal));
      if (showIcon) showIcon.hidden = reveal;
      if (hideIcon) hideIcon.hidden = !reveal;
    });
  });
})();
