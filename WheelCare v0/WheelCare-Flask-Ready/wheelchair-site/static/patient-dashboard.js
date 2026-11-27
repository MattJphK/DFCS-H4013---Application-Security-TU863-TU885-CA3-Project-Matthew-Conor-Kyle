const dialog = document.getElementById('request-dialog');
const form = document.getElementById('request-form');
const message = document.getElementById('request-message');
const start = document.getElementById('start-date');
const end = document.getElementById('end-date');
const chairId = document.getElementById('wheelchair-id');
function localDateString(date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}
const localToday = localDateString(new Date());
start.min = localToday;
end.min = localToday;
document.querySelectorAll('.request-btn').forEach(button => {
  button.addEventListener('click', () => {
    form.reset();
    message.hidden = true;
    chairId.value = button.dataset.chairId;
    document.getElementById('chosen-chair').textContent = `Selected: ${button.dataset.chair}`;
    dialog.showModal();
  });
});
document.querySelector('.close-dialog').addEventListener('click', () => dialog.close());
start.addEventListener('change', () => {
  end.min = start.value || localToday;
  if (end.value && end.value < end.min) end.value = '';
});
form.addEventListener('submit', event => {
  if (!chairId.value || !start.value || !end.value || start.value < localToday || end.value < start.value) {
    event.preventDefault();
    message.textContent = 'Please select a wheelchair and valid rental dates.';
    message.hidden = false;
  }
});
