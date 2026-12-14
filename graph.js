/* Evidence-aware graph: no synthetic entity-to-entity connections. */
(() => {
  const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  function shortestPath(links, start, end) {
    if (!start || !end) return null;
    const queue = [[start]], seen = new Set([start]);
    for (let i = 0; i < queue.length; i++) {
      const path = queue[i], current = path[path.length - 1];
      if (current === end) return path;
      for (const edge of links) {
        const next = edge.source === current ? edge.target : edge.target === current ? edge.source : null;
        if (next && !seen.has(next)) { seen.add(next); queue.push([...path, next]); }
      }
    }
    return null;
  }
  let mountedCase, saved = {};
  function render(data) {
    const root = document.querySelector('#graphCanvas');
    if (mountedCase !== data.case.id) { saved = {}; mountedCase = data.case.id; }
    const entities = [...new Map((data.entities || []).filter(e => e.name).map(e => [e.name, e])).values()];
    const types = [...new Set(entities.map(e => e.type || 'Entity'))].sort();
    root.innerHTML = `<div class="graph-tools"><label>Search<input data-g="search" type="search" placeholder="Entity name" value="${esc(saved.search || '')}"></label><label>Type<select data-g="type"><option value="">All types</option>${types.map(t => `<option ${saved.type === t ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label><label>Relationship<select data-g="relation"><option value="">All recorded links</option>${[...new Set((data.relationships || []).map(e => e.relation || 'Associated with'))].map(t => `<option ${saved.relation === t ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label><label>From<input data-g="from" type="date" value="${esc(saved.from || '')}"></label><label>To<input data-g="to" type="date" value="${esc(saved.to || '')}"></label></div><div class="graph-tools"><label>Path start<select data-g="start"><option value="">Choose entity</option>${entities.map(e => `<option value="${esc(e.name)}" ${saved.start === e.name ? 'selected' : ''}>${esc(e.label || e.name)}</option>`).join('')}</select></label><label>Path end<select data-g="end"><option value="">Choose entity</option>${entities.map(e => `<option value="${esc(e.name)}" ${saved.end === e.name ? 'selected' : ''}>${esc(e.label || e.name)}</option>`).join('')}</select></label><button type="button" data-g="trace">Trace path</button><button type="button" data-g="clear">Clear filters</button><button type="button" data-g="in" aria-label="Zoom in">+</button><button type="button" data-g="out" aria-label="Zoom out">−</button><button type="button" data-g="reset">Reset view</button><button type="button" data-g="export">Export SVG</button></div><p class="graph-help">Drag nodes to arrange them. Drag the background to pan. Use +/− or mouse wheel to zoom. Select a node or connection for its source details.</p><div data-g="status" class="graph-status" role="status"></div><svg class="interactive-graph" viewBox="0 0 900 520" aria-label="Interactive entity relationship graph"><g data-g="viewport"></g></svg><div class="graph-key">Blue: people/accounts · Teal: devices · Amber: files · Red: network indicators · Purple: other<br>Solid links: evidence reference · Dashed: feed/recorded association, not proof of causation</div><div data-g="detail" class="graph-detail" aria-live="polite">Select an entity or connection to inspect it.</div>`;
    const get = key => root.querySelector(`[data-g="${key}"]`);
    const svg = root.querySelector('svg'), viewport = get('viewport');
    let positions = new Map(), view = {x:0,y:0,k:1}, selected = null, highlighted = null, links = [], visible = [];
    const transform = () => viewport.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.k})`);
    function filter() {
      for (const key of ['search','type','relation','from','to','start','end']) saved[key] = get(key).value;
      visible = entities.filter(e => (!saved.type || (e.type || 'Entity') === saved.type) && (!saved.search || `${e.name} ${e.label || ''}`.toLowerCase().includes(saved.search.toLowerCase())));
      const names = new Set(visible.map(e => e.name));
      links = (data.relationships || []).filter(e => {
        if (!names.has(e.source) || !names.has(e.target) || (saved.relation && (e.relation || 'Associated with') !== saved.relation)) return false;
        if (saved.from || saved.to) {
          const time = Date.parse(e.time);
          if (!Number.isFinite(time)) return false;
          if (saved.from && time < Date.parse(saved.from+'T00:00:00')) return false;
          if (saved.to && time >= Date.parse(saved.to+'T00:00:00') + 86400000) return false;
        }
        return true;
      });
      visible.forEach((e, i) => { if (!positions.has(e.name)) { const angle = i * Math.PI * 2 / Math.max(visible.length,1); positions.set(e.name,{x:450+Math.cos(angle)*330,y:260+Math.sin(angle)*175}); } });
      highlighted = null;
      get('status').textContent = `${visible.length} of ${entities.length} entities · ${links.length} recorded connections${(saved.from || saved.to) ? ' · Undated connections excluded' : ''}`;
      paint();
    }
    function paint() {
      const onPath = (a,b) => highlighted && highlighted.some((n,i) => i && ((n===a && highlighted[i-1]===b)||(n===b && highlighted[i-1]===a)));
      viewport.innerHTML = links.map((e,i) => {
        const a=positions.get(e.source),b=positions.get(e.target),active=onPath(e.source,e.target);
        return `<g class="ig-edge ${e.evidence_id ? 'backed' : 'association'} ${active?'path-highlight':''}" data-edge="${i}" tabindex="0" role="button" aria-label="${esc(e.source+' '+(e.relation || 'Associated with')+' '+e.target)}"><line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/><text x="${(a.x+b.x)/2}" y="${(a.y+b.y)/2-8}" text-anchor="middle">${esc(String(e.relation || 'Associated with').slice(0,36))}</text><title>${esc(e.relation || 'Associated with')}</title></g>`;
      }).join('') + visible.map((e,i) => {
        const p=positions.get(e.name),type=String(e.type||'entity').toLowerCase();
        const kind=/user|email|account|person/.test(type)?'person':/host|endpoint|device/.test(type)?'device':/evidence|file|artifact|archive/.test(type)?'file':/ip|domain|url/.test(type)?'network':'other';
        const glyph={person:'@',device:'▣',file:'▤',network:'◎',other:'◇'}[kind];
        return `<g class="ig-node ${kind} ${selected===e.name?'selected':''} ${highlighted?.includes(e.name)?'path-highlight':''}" data-node="${i}" transform="translate(${p.x} ${p.y})" tabindex="0" role="button" aria-label="${esc((e.label||e.name)+' · '+(e.type||'Entity'))}"><circle r="23"/><text text-anchor="middle" y="6" class="ig-glyph">${glyph}</text><text text-anchor="middle" y="42">${esc(String(e.label||e.name).slice(0,28))}</text><text text-anchor="middle" y="58" class="ig-type">${esc(e.type||'Entity')}</text><title>${esc(e.name)}</title></g>`;
      }).join(''); transform();
    }
    function evidenceMarkup(ids) {
      return [...new Set(ids.filter(Boolean))].map(id => {
        const evidence=(data.evidence||[]).find(e=>e.id===id);
        return evidence ? `<button type="button" data-evidence="${esc(id)}">Inspect ${esc(id)} · ${esc(evidence.name)}</button>` : `<p>Referenced evidence ${esc(id)} is unavailable in this case.</p>`;
      }).join('');
    }
    function inspect(target) {
      const node=target.closest('[data-node]'),edge=target.closest('[data-edge]');
      if(node) {
        const e=visible[Number(node.dataset.node)]; selected=e.name;
        const related=(data.relationships||[]).filter(l=>l.source===e.name||l.target===e.name);
        get('detail').innerHTML=`<h3>${esc(e.label||e.name)}</h3><p>${esc(e.type||'Entity')} · ${esc(e.name)}</p><p>${related.length} recorded connections. Membership in this case alone does not establish a relationship.</p>${evidenceMarkup([...(data.evidence||[]).filter(item=>item.id===e.name).map(item=>item.id),...related.map(l=>l.evidence_id)])}<ul>${related.map(l=>`<li>${esc(l.source)} — ${esc(l.relation||'Associated with')} — ${esc(l.target)}<br>${esc(l.time||'Timestamp unavailable')} · ${esc(l.source_feed|| (l.evidence_id?'Evidence extraction':'Source not recorded'))}</li>`).join('')}</ul>`; paint();
      } else if(edge) {
        const e=links[Number(edge.dataset.edge)];
        get('detail').innerHTML=`<h3>${esc(e.relation||'Associated with')}</h3><p>${esc(e.source)} — ${esc(e.target)}</p><p>${esc(e.time||'Timestamp unavailable')}</p><p>${e.evidence_id?'Evidence-referenced extraction; examiner verification required.':e.source_feed?'Imported co-occurrence from '+esc(e.source_feed)+'. Not proof of causation.':'Recorded association; supporting source not recorded.'}</p>${evidenceMarkup([e.evidence_id])}`;
      }
    }
    svg.addEventListener('keydown',e=>{ if(e.key==='Enter'||e.key===' ') {e.preventDefault();inspect(e.target);} });
    for(const key of ['search','type','relation','from','to']) get(key).addEventListener(key==='search'?'input':'change',filter);
    get('trace').onclick=()=>{
      saved.start=get('start').value; saved.end=get('end').value;
      const names=new Set(visible.map(e=>e.name));
      highlighted=names.has(saved.start)&&names.has(saved.end)?shortestPath(links,saved.start,saved.end):null;
      get('status').textContent=highlighted?`Undirected recorded path: ${highlighted.join(' → ')}. A connection is not proof of causation.`:'No path in the current filtered graph. Choose two visible entities or clear filters.'; paint();
    };
    get('clear').onclick=()=>{ ['search','type','relation','from','to','start','end'].forEach(k=>get(k).value=''); filter(); };
    const zoom=factor=>{const next=Math.min(4,Math.max(.25,view.k*factor));view.x=450-(450-view.x)*next/view.k;view.y=260-(260-view.y)*next/view.k;view.k=next;transform();};
    get('in').onclick=()=>zoom(1.2); get('out').onclick=()=>zoom(1/1.2);
    get('reset').onclick=()=>{positions.clear();view={x:0,y:0,k:1};filter();};
    svg.addEventListener('wheel',e=>{e.preventDefault();zoom(e.deltaY<0?1.1:1/1.1);},{passive:false});
    let drag=null;
    const point=e=>{const p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(svg.getScreenCTM().inverse());};
    svg.addEventListener('pointerdown',e=>{if(e.button!==0)return;const p=point(e),node=e.target.closest('[data-node]');drag={p,target:e.target,distance:0,node:node?visible[Number(node.dataset.node)].name:null};svg.setPointerCapture(e.pointerId);});
    svg.addEventListener('pointermove',e=>{if(!drag)return;const p=point(e),dx=p.x-drag.p.x,dy=p.y-drag.p.y;drag.distance+=Math.abs(dx)+Math.abs(dy);if(drag.node){const n=positions.get(drag.node);n.x+=dx/view.k;n.y+=dy/view.k;paint();}else{view.x+=dx;view.y+=dy;transform();}drag.p=p;});
    svg.addEventListener('pointerup',()=>{const previous=drag;drag=null;if(previous&&previous.distance<6)inspect(previous.target);});svg.addEventListener('pointercancel',()=>{drag=null;});
    get('export').onclick=()=>{
      const clone=svg.cloneNode(true); clone.setAttribute('xmlns','http://www.w3.org/2000/svg');clone.setAttribute('width','900');clone.setAttribute('height','520');
      const style=document.createElementNS('http://www.w3.org/2000/svg','style');style.textContent=graphStyles;clone.prepend(style);
      const url=URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)],{type:'image/svg+xml'}));const a=document.createElement('a');a.href=url;a.download='forensiq-entity-graph.svg';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    };
    filter();
  }
  const graphStyles=`svg{background:#0d1c28} .ig-edge line{stroke:#668e9e;stroke-width:2;stroke-dasharray:6 5}.ig-edge.backed line{stroke:#60d8bd;stroke-dasharray:none}.ig-edge text{fill:#aac0cc;font:11px sans-serif;paint-order:stroke;stroke:#0d1c28;stroke-width:4px;stroke-linejoin:round}.ig-node circle{fill:#29304d;stroke:#b19bff;stroke-width:2}.ig-node.person circle{stroke:#77bdff}.ig-node.device circle{stroke:#60d8bd}.ig-node.file circle{stroke:#e2bc6e}.ig-node.network circle{stroke:#f27683}.ig-node text{fill:#e8f0fa;font:12px sans-serif}.ig-node .ig-glyph{font-size:20px}.ig-node .ig-type{fill:#9db2c3;font-size:10px}.ig-node.selected circle{stroke-width:5}.ig-edge.path-highlight line{stroke:#ffdf70;stroke-width:5}.ig-node.path-highlight circle{stroke:#ffdf70;stroke-width:4}`;
  const style=document.createElement('style');style.textContent=graphStyles;document.head.append(style);
  window.ForensiqGraph={render,shortestPath};
})();
