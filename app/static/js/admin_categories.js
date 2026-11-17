(() => {
  "use strict";

  const form = document.getElementById("category-create-form");
  const list = document.getElementById("category-list");
  const feedback = document.getElementById("category-feedback");
  const loading = document.getElementById("category-loading");
  const token = document.querySelector('meta[name="csrf-token"]')?.content;
  if (!form || !list || !feedback || !loading || !token) return;

  const showFeedback = (message, isError = false) => {
    feedback.textContent = message;
    feedback.classList.remove("flash-error", "flash-success", "flash");
    if (message) feedback.classList.add("flash", isError ? "flash-error" : "flash-success");
  };

  const setBusy = (busy) => {
    loading.hidden = !busy;
    form.setAttribute("aria-busy", String(busy));
    form.querySelectorAll("button, input").forEach((control) => { control.disabled = busy; });
    list.querySelectorAll("button, input").forEach((control) => { control.disabled = busy; });
  };

  const send = async (url, method, body) => {
    setBusy(true);
    showFeedback("");
    try {
      const response = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json", "X-CSRFToken": token },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.message || "The category request could not be completed.");
      return result;
    } finally {
      setBusy(false);
    }
  };

  const appendCategory = (category) => {
    list.querySelector(".category-empty")?.remove();
    const row = document.createElement("tr");
    row.dataset.categoryId = category.category_id;
    const nameCell = document.createElement("td");
    const input = document.createElement("input");
    input.id = `category-name-${category.category_id}`;
    input.className = "category-name-input";
    input.name = "name";
    input.maxLength = 100;
    input.required = true;
    input.value = category.name;
    const label = document.createElement("label");
    label.className = "sr-only";
    label.htmlFor = input.id;
    label.textContent = "Category name";
    nameCell.append(label, input);

    const actions = document.createElement("td");
    actions.className = "category-actions";
    const rename = document.createElement("button");
    rename.type = "button";
    rename.className = "button button-small category-rename";
    rename.textContent = "Save name";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "button button-small button-danger category-delete";
    remove.textContent = "Remove";
    actions.append(rename, remove);
    row.append(nameCell, actions);
    list.append(row);
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = form.elements.name;
    try {
      const result = await send("/api/admin/categories", "POST", { name: input.value });
      appendCategory(result.category);
      form.reset();
      input.focus();
      showFeedback("Category added.");
    } catch (error) {
      showFeedback(error.message, true);
    }
  });

  list.addEventListener("click", async (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    const row = button.closest("tr[data-category-id]");
    if (!row) return;
    const categoryId = row.dataset.categoryId;
    const input = row.querySelector(".category-name-input");
    try {
      if (button.classList.contains("category-rename")) {
        const result = await send(`/api/admin/categories/${categoryId}`, "PATCH", { name: input.value });
        input.value = result.category.name;
        showFeedback("Category renamed.");
      } else if (button.classList.contains("category-delete")) {
        if (!window.confirm(`Remove category “${input.value}”? This cannot be undone.`)) return;
        await send(`/api/admin/categories/${categoryId}`, "DELETE");
        row.remove();
        if (!list.querySelector("tr[data-category-id]")) {
          const emptyRow = document.createElement("tr");
          emptyRow.className = "category-empty";
          const cell = document.createElement("td");
          cell.colSpan = 2;
          cell.className = "empty-state";
          cell.textContent = "No categories are available.";
          emptyRow.append(cell);
          list.append(emptyRow);
        }
        showFeedback("Category removed.");
      }
    } catch (error) {
      showFeedback(error.message, true);
    }
  });

  list.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target.matches(".category-name-input")) {
      event.preventDefault();
      event.target.closest("tr").querySelector(".category-rename").click();
    }
  });
})();
