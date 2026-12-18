"""Server-rendered charts; no browser JavaScript or external assets."""

COLORS = {
    '양호': '#20b583',
    '취약 의심': '#ee6e70',
    '확인 필요': '#f2aa35',
    '접속 오류': '#93a4ba',
}


def status_chart(counts):
    total = sum(counts.values())
    if not total:
        return '<div class="chart-empty">완료된 점검 결과가 없습니다.</div>'
    start = 0
    stops = []
    legend = []
    for status, color in COLORS.items():
        count = counts.get(status, 0)
        end = start + count / total * 100
        if count:
            stops.append(f'{color} {start:.2f}% {end:.2f}%')
        legend.append(f'<div class="legend-row"><span class="legend-name"><i style="background:{color}"></i>{status}</span><strong>{count}</strong></div>')
        start = end
    gradient = ','.join(stops)
    return f'<div class="status-chart"><div class="donut" role="img" aria-label="최신 점검 판정 분포" style="background:conic-gradient({gradient})"><div class="donut-center"><strong>{total}</strong><span>점검 결과</span></div></div><div class="legend">{"".join(legend)}</div></div>'


def trend_chart(rows):
    if not rows:
        return '<div class="chart-empty">완료된 점검이 쌓이면 추이가 표시됩니다.</div>'
    rows = list(reversed(rows))
    high = max(max(int(row['total']), 1) for row in rows)
    width = 560
    height = 190
    chart_top = 22
    chart_bottom = 146
    bar_width = 34
    step = width / len(rows)
    parts = [f'<svg class="trend-svg" viewBox="0 0 {width} {height}" role="img" aria-label="최근 완료 점검의 양호 및 취약 의심 건수">']
    for guide in (0, .5, 1):
        y = chart_bottom - (chart_bottom-chart_top)*guide
        parts.append(f'<line x1="0" x2="{width}" y1="{y:.1f}" y2="{y:.1f}" stroke="#e8edf5" stroke-width="1"/>')
    for index, row in enumerate(rows):
        x = step * (index + .5) - bar_width / 2
        total = int(row['total'])
        bad = int(row['bad'])
        good = int(row['good'])
        other = max(total-bad-good, 0)
        bad_height = bad / high * (chart_bottom-chart_top)
        good_height = good / high * (chart_bottom-chart_top)
        other_height = other / high * (chart_bottom-chart_top)
        if good_height:
            parts.append(f'<rect x="{x:.1f}" y="{chart_bottom-good_height:.1f}" width="{bar_width}" height="{good_height:.1f}" rx="4" fill="#20b583"/>')
        if bad_height:
            parts.append(f'<rect x="{x:.1f}" y="{chart_bottom-good_height-bad_height:.1f}" width="{bar_width}" height="{bad_height:.1f}" rx="4" fill="#ee6e70"/>')
        if other_height:
            parts.append(f'<rect x="{x:.1f}" y="{chart_bottom-good_height-bad_height-other_height:.1f}" width="{bar_width}" height="{other_height:.1f}" rx="4" fill="#a7b4c7"/>')
        parts.append(f'<text x="{x+bar_width/2:.1f}" y="174" text-anchor="middle" font-size="12" fill="#7b8ca3">#{int(row["id"])}</text>')
    parts.append('</svg>')
    return ''.join(parts)
