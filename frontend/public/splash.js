// Called by the desktop shell if the backend cannot start.
window.__setError = function (message) {
  document.body.classList.add("failed");
  var p = document.getElementById("msg");
  p.className = "err";
  p.textContent = message;
};
