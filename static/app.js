// Konfirmasi sebelum aksi berbahaya (tanpa inline script, kompatibel dengan CSP).
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) {
    e.preventDefault();
  }
});
