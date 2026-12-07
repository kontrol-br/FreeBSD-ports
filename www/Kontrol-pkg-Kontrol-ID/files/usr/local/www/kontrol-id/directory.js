/* Group lookup uses the server currently selected in the form, before Save. */
function setupKontrolDirectoryPicker(groupId, serverId, dialogId) {
    const field = document.getElementById(groupId);
    const server = document.getElementById(serverId);
    const modal = $('#' + dialogId);
    if (!field || !server || !modal.length) return;
    // Bootstrap overlays belong under body, outside the package editor's panels and form.
    modal.addClass('kid-directory-dialog').appendTo(document.body)
        .attr({tabindex:-1, 'aria-modal':'true', 'aria-labelledby':dialogId + '-title'});
    modal.find('.modal-title').attr('id', dialogId + '-title');
    const body = modal.find('.modal-body');
    const footer = modal.find('.modal-footer');
    const prefix = 'ADSID1:';
    function unpack() {
        if (!field.value.startsWith(prefix)) return null;
        try { return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(field.value.slice(prefix.length)), c => c.charCodeAt(0)))); }
        catch { return {server: '', groups: []}; }
    }
    function pack(value) {
        return prefix + btoa(Array.from(new TextEncoder().encode(JSON.stringify(value)), n => String.fromCharCode(n)).join(''));
    }
    const ui = $('<div>').insertAfter(field);
    const summary = $('<div>').appendTo(ui);
    function button(label, fn, parent) {
        return $('<button type="button" class="btn btn-default btn-sm">').text(label).on('click', fn).appendTo(parent);
    }
    const open = button('Select AD groups…', start, ui).attr({'aria-haspopup':'dialog', 'aria-controls':modal.attr('id')});
    const manual = button('Enter group names manually', () => {
        if (!window.confirm('Replace the directory selection with a manually entered list of group names?')) return;
        field.value = ''; refresh(); field.focus();
    }, ui);
    const selection = $('<div class="kid-ad-selected">').appendTo(body);
    const search = $('<input type="search" class="form-control" aria-label="Search this directory" placeholder="Search groups in this branch">').appendTo(body);
    const path = $('<ol class="breadcrumb" aria-label="Directory path">').appendTo(body);
    const info = $('<div role="status" aria-live="polite">').appendTo(body);
    const rows = $('<div class="list-group">').appendTo(body);
    const more = button('More results', () => loadPage(true), body);
    button('Cancel', () => modal.modal('hide'), footer);
    const use = button('Use selected groups', () => {
        field.value = pack({server: server.value, groups: Array.from(draft, ([sid,name]) => ({sid,name}))});
        field.dispatchEvent(new Event('change', {bubbles:true})); refresh();
        modal.modal('hide');
    }, footer).removeClass('btn-default').addClass('btn-primary');
    let draft = new Map(), parents = [], cursor = '', timeout, request;
    function cancelPending() {
        clearTimeout(timeout);
        if (request) { request.abort(); request = null; }
    }
    function showDraft() {
        selection.empty().toggle(draft.size > 0).append(document.createTextNode('Selected: '));
        for (const [sid,name] of draft) {
            button(name + ' ×', () => {
                draft.delete(sid); rows.find('input').filter((_, el) => el.value === sid).prop('checked', false);
                showDraft();
            }, selection).attr('aria-label','Remove ' + name);
        }
        use.prop('disabled', draft.size === 0);
    }
    function refresh() {
        const saved = unpack();
        const active = !field.disabled && server.value !== 'Local Database';
        ui.toggle(active); $(field).toggle(!saved);
        summary.empty();
        if (saved && saved.server === server.value) {
            $('<strong class="text-primary">').text(saved.groups.map(g => g.name).join(', ')).appendTo(summary);
        } else if (saved) {
            summary.text('Select groups again for the current server.');
        }
        manual.toggle(Boolean(saved));
        if (!active && modal.is(':visible')) modal.modal('hide');
    }
    function start() {
        const saved = unpack();
        draft = new Map(saved && saved.server === server.value ? saved.groups.map(g => [g.sid,g.name]) : []);
        parents = [{dn:'',name:'Base DN'}]; search.val(''); showDraft();
        modal.modal('show'); loadPage(false);
    }
    function loadPage(append) {
        cancelPending();
        const parent = parents[parents.length-1];
        if (!append) { rows.empty(); cursor = ''; }
        more.hide(); info.text('Loading groups…'); path.empty();
        parents.forEach((node, i) => {
            const item = $('<li>').appendTo(path);
            if (i === parents.length - 1) item.addClass('active').attr('aria-current','location').text(node.name);
            else button(node.name, () => {parents.length=i+1; search.val(''); loadPage(false);}, item)
                .removeClass('btn-default btn-sm').addClass('btn-link');
        });
        const csrf = field.form.querySelector('[name="__csrf_magic"]');
        request = $.ajax({url:'/kontrol_id_directory.php', type:'POST', dataType:'json',
            data:{server:server.value, parent:parent.dn, query:search.val(), cursor:cursor,
                __csrf_magic:csrf ? csrf.value : ''}});
        request.done(data => {
            if (!Array.isArray(data.rows)) { info.text('Invalid directory response.'); return; }
            for (const row of data.rows) {
                if (!row.sid) {
                    $('<button type="button" class="list-group-item">').append(
                        $('<i class="fa fa-folder-open-o" aria-hidden="true">'), document.createTextNode(' ' + row.name)
                    ).on('click', () => { parents.push(row); search.val(''); body.scrollTop(0); loadPage(false); }).appendTo(rows);
                } else {
                    const line = $('<div class="list-group-item">').appendTo(rows);
                    const label = $('<label>').appendTo(line);
                    $('<input type="checkbox">').val(row.sid).prop('checked',draft.has(row.sid)).on('change',function () {
                        if (this.checked) draft.set(row.sid,row.name); else draft.delete(row.sid);
                        showDraft();
                    }).appendTo(label);
                    label.append(document.createTextNode(' ' + row.name));
                    if (search.val()) $('<small class="text-muted">').text(' — ' + row.dn).appendTo(line);
                }
            }
            cursor = data.cursor; more.toggle(Boolean(cursor));
            info.text(rows.children().length ? '' : 'No matching groups or folders.');
        }).fail((xhr, status) => { if (status !== 'abort') info.text(xhr.responseJSON?.error || 'Directory request failed.'); });
    }
    search.on('input', () => { cancelPending(); timeout = setTimeout(() => loadPage(false), 300); })
        .on('keydown', e => { if(e.key === 'Enter') {e.preventDefault(); loadPage(false);} });
    modal.on('show.bs.modal', () => modal.removeAttr('aria-hidden'))
        .on('shown.bs.modal', () => { if (window.matchMedia('(pointer: fine)').matches) search.trigger('focus'); })
        .on('hide.bs.modal', cancelPending)
        .on('hidden.bs.modal', () => { if (open.is(':visible')) open.trigger('focus'); modal.attr('aria-hidden','true'); });
    $(server).on('change', () => { if (modal.is(':visible')) modal.modal('hide'); refresh(); });
    new MutationObserver(refresh).observe(field,{attributes:true,attributeFilter:['disabled']});
    refresh();
}

events.push(function () {
    setupKontrolDirectoryPicker('ad_groups', 'auth_server', 'kid-ad-directory');
    setupKontrolDirectoryPicker('basic_ad_groups', 'basic_auth_server', 'kid-basic-directory');
});
