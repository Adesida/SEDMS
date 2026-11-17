"use strict";

// The search is server-rendered. This small progressive enhancement provides
// immediate feedback while the browser requests the filtered result page.
const searchForm = document.getElementById("document-search-form");
const loadingStatus = document.getElementById("search-loading");

if (searchForm && loadingStatus) {
  searchForm.addEventListener("submit", (event) => {
    const from = searchForm.elements.date_from.value;
    const to = searchForm.elements.date_to.value;
    if (from && to && from > to) {
      event.preventDefault();
      loadingStatus.hidden = true;
      const error = document.createElement("p");
      error.className = "search-error";
      error.setAttribute("role", "alert");
      error.textContent = "Start date must not be after end date.";
      const oldError = searchForm.parentElement.querySelector(".search-error");
      if (oldError) oldError.remove();
      searchForm.before(error);
      return;
    }
    loadingStatus.hidden = false;
  });
}
