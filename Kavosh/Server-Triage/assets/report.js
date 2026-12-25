(function () {
    'use strict';
    var fa = document.documentElement.lang === 'fa';
    function normalize(value) {
        return value.toLowerCase().replace(/[۰-۹٠-٩]/g,function (n) {
            var code = n.charCodeAt(0);
            return String(code - (code > 1775 ? 1776 : 1632));
        }).replace(/ي/g,'ی').replace(/ك/g,'ک').replace(/\u200c/g,'');
    }
    function get(id) { return document.getElementById(id); }
    function list(q, root) { return Array.prototype.slice.call((root || document).querySelectorAll(q)); }
    var panels = list('details.panel'), box = get('search'), level = get('level'), timer;
    function openAll(value) { panels.forEach(function (p) { p.open = value; }); }
    function refresh() {
        var words = normalize(box.value).split(/\s+/).filter(Boolean);
        var active = words.length || level.value, total = 0;
        panels.forEach(function (panel) {
            var n = 0, label = panel.querySelector('summary').firstChild.textContent.toLowerCase();
            list('tbody tr,.row',panel).forEach(function (row) {
                var inLevel = !level.value || !!row.querySelector('.' + level.value);
                var value = label + ' ' + (row.cells ? list('td',row).map(function(c){return c.textContent;}).join(' ') : row.textContent).toLowerCase();
                if (fa) { value = normalize(value); }
                row.hidden = !inLevel || !words.every(function (s) { return value.indexOf(s) !== -1; });
                if (!row.hidden) { n += 1; }
            });
            panel.hidden = !!active && n === 0;
            panel.querySelector('.count').textContent = n;
            if (active && n) { panel.open = true; }
            total += n;
        });
        list('main section[data-group]').forEach(function (g) {
            g.hidden = !!active && !list('details',g).some(function (p) { return !p.hidden; });
        });
        get('n').textContent = active ? total + (fa ? ' ردیف مطابق' : ' matching rows') : (fa ? 'همهٔ مشاهدات' : 'All observations');
    }
    get('clear').onclick = function () { box.value = ''; level.value = ''; refresh(); };
    get('open').onclick = function () { openAll(true); };
    get('close').onclick = function () { openAll(false); };
    get('print').onclick = function () { window.print(); };
    box.oninput = function () { clearTimeout(timer); timer = setTimeout(refresh,120); };
    level.onchange = refresh;
    list('thead th').forEach(function (cell) {
        function sort() {
            var body = cell.parentNode.parentNode.parentNode.tBodies[0];
            var order = cell.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
            var col = cell.cellIndex;
            list('th',cell.parentNode).forEach(function (h) { h.removeAttribute('aria-sort'); });
            cell.setAttribute('aria-sort',order === 1 ? 'ascending' : 'descending');
            list('tr',body).sort(function (a,b) {
                var x = a.cells[col].textContent, y = b.cells[col].textContent;
                return order * (x && y && isFinite(x) && isFinite(y) ? Number(x)-Number(y) : x.localeCompare(y));
            }).forEach(function (r) { body.appendChild(r); });
        }
        cell.tabIndex = 0;
        cell.title = fa ? 'مرتب‌سازی این ستون' : 'Sort this column';
        cell.onclick = sort;
        cell.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); sort(); } };
    });
    var snapshot;
    window.onbeforeprint = function () {
        snapshot = { text: box.value, level: level.value, open: panels.map(function (p) { return p.open; }) };
        get('clear').onclick(); openAll(true);
    };
    window.onafterprint = function () {
        if (!snapshot) { return; }
        box.value = snapshot.text; level.value = snapshot.level; refresh();
        panels.forEach(function (p,i) { p.open = snapshot.open[i]; });
    };
    function go() {
        var el = get(location.hash.slice(1));
        if (el) {
            if (el.hidden || (el.closest && el.closest('section') && el.closest('section').hidden)) { get('clear').onclick(); }
            if (el.tagName === 'DETAILS') { el.open = true; }
            el.scrollIntoView();
        }
    }
    window.onhashchange = go;
    list('nav a,.stat').forEach(function(link){
        link.addEventListener('click',function(){
            var to = get(link.hash.slice(1));
            if (to && to.hidden) { get('clear').onclick(); }
            if (to && to.tagName === 'DETAILS') { to.open = true; }
        });
    });
    function updateTab(){
        var current = location.hash || '#overview';
        list('nav a').forEach(function(a){ a.classList.toggle('active',a.hash === current); });
    }
    window.addEventListener('hashchange',updateTab);
    updateTab();
    if (location.hash) { go(); }
}());
