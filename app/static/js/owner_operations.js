"use strict";

document.querySelectorAll("form[data-owner-action]").forEach((form) => {
  form.addEventListener("submit", () => {
    form.setAttribute("aria-busy", "true");
    form.querySelectorAll("button[type=submit]").forEach((button) => {
      button.disabled = true;
    });
    const status = form.querySelector(".owner-loading");
    if (status) status.hidden = false;
  });
});

const metadataPanel = document.getElementById("edit-metadata");
if (metadataPanel && window.location.hash === "#edit-metadata") {
  metadataPanel.open = true;
}
