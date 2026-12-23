// Keep the full reference readable without JavaScript or the Material theme.
function kumadePolicyTable() {
  const panel = document.querySelector(".km-policy");
  if (!panel || panel.dataset.ready) return;
  panel.dataset.ready = "true";
  const controls = panel.querySelector(".km-policy-controls");
  const search = controls.querySelector("input");
  const [policy, sensitivity] = controls.querySelectorAll("select");
  const rows = Array.from(panel.querySelectorAll("tbody tr"), row => ({
    row, terms: row.textContent.toLowerCase(), tags: row.dataset.tags.split(" ")
  }));
  function apply() {
    const terms = search.value.toLowerCase().trim().split(/\s+/);
    let count = 0;
    for (const entry of rows) {
      entry.row.hidden = (policy.value && entry.row.dataset.start !== policy.value) ||
        (sensitivity.value && !entry.tags.includes(sensitivity.value)) ||
        !terms.every(term => entry.terms.includes(term));
      if (!entry.row.hidden) count++;
    }
    controls.querySelector("output").textContent = count + " / " + rows.length;
    panel.querySelector(".km-policy-scroll").scrollTop = 0;
  }
  search.addEventListener("input", apply);
  policy.addEventListener("change", apply);
  sensitivity.addEventListener("change", apply);
  controls.querySelector("button").addEventListener("click", () => {
    search.value = policy.value = sensitivity.value = "";
    apply();
    search.focus();
  });
  controls.hidden = false;
  apply();
}

if (typeof document$ !== "undefined") document$.subscribe(kumadePolicyTable);
else kumadePolicyTable();
