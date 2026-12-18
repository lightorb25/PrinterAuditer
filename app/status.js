// 점검 현황 화면: 체크박스 전체 선택과 선택 개수 표시. 외부 라이브러리 없음.
(function () {
  var boxes = Array.prototype.slice.call(document.querySelectorAll('input[name="printer_id"]'));
  var all = document.getElementById('select-all');
  var count = document.querySelector('[data-selected-count]');
  var button = document.querySelector('[data-rescan]');
  var issues = document.querySelector('[data-select="issues"]');
  var del = document.querySelector('[data-delete]');
  if (!boxes.length) return;
  function update() {
    var n = boxes.filter(function (b) { return b.checked; }).length;
    if (count) count.textContent = '선택한 프린터 ' + n + '대';
    if (button) button.disabled = n === 0;
    if (del) del.disabled = n === 0;
    if (all) { all.checked = n === boxes.length; all.indeterminate = n > 0 && n < boxes.length; }
  }
  boxes.forEach(function (b) { b.addEventListener('change', update); });
  if (all) all.addEventListener('change', function () { boxes.forEach(function (b) { b.checked = all.checked; }); update(); });
  if (issues) issues.addEventListener('click', function () {
    boxes.forEach(function (b) { b.checked = b.dataset.verdict === 'bad' || b.dataset.verdict === 'check'; });
    update();
  });
  if (del) del.addEventListener('click', function (e) {
    var n = boxes.filter(function (b) { return b.checked; }).length;
    if (!window.confirm('선택한 프린터 ' + n + '대를 삭제할까요?\n지난 점검 기록은 점검 이력에 남습니다.')) e.preventDefault();
  });
  update();
})();
