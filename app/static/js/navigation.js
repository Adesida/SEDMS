(() => {
  const button = document.querySelector(".nav-toggle");
  const navigation = document.getElementById("primary-navigation");
  if (!button || !navigation) return;

  document.documentElement.classList.add("js");
  const closeMenu = () => {
    navigation.classList.remove("is-open");
    button.setAttribute("aria-expanded", "false");
  };

  button.addEventListener("click", () => {
    const open = button.getAttribute("aria-expanded") !== "true";
    button.setAttribute("aria-expanded", String(open));
    navigation.classList.toggle("is-open", open);
  });

  navigation.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      closeMenu();
      button.focus();
    }
  });

  navigation.addEventListener("click", (event) => {
    if (event.target.closest("a")) closeMenu();
  });
})();
