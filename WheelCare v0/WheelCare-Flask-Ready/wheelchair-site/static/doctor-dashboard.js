// Filtering and edit-dialog interaction. Rental changes are submitted to Flask.
const search = document.getElementById('request-search');
const filter = document.getElementById('status-filter');
const rows = [...document.querySelectorAll('#requests-body tr')];
const notice = document.getElementById('table-message');
function filterRows() {
  const term = search.value.trim().toLowerCase();
  let shown = 0;
  for (const row of rows) {
    const visible = (filter.value === 'all' || row.dataset.status === filter.value) && (row.dataset.search || '').includes(term);
    row.hidden = !visible;
    if (visible) shown++;
  }
  notice.textContent = shown ? '' : 'No matching requests found.';
}
search.addEventListener('input', filterRows);
filter.addEventListener('change', filterRows);
const dialog = document.getElementById('edit-dialog');
const form = document.getElementById('edit-form');
document.querySelectorAll('.edit-btn').forEach(button => button.addEventListener('click', () => {
  form.action = `/doctor/rentals/${encodeURIComponent(button.dataset.id)}/update`;
  document.getElementById('edit-summary').textContent = `#${button.dataset.id} · ${button.dataset.patient} · ${button.dataset.chair}`;
  document.getElementById('edit-start').value = button.dataset.start;
  document.getElementById('edit-end').value = button.dataset.end;
  document.getElementById('edit-status').value = button.dataset.status;
  document.getElementById('edit-message').hidden = true;
  dialog.showModal();
}));
document.querySelector('.close-dialog').addEventListener('click', () => dialog.close());
form.addEventListener('submit', event => {
  if (document.getElementById('edit-end').value < document.getElementById('edit-start').value) {
    event.preventDefault();
    const msg = document.getElementById('edit-message');
    msg.textContent = 'Return date cannot be before the start date.';
    msg.hidden = false;
  }
});
