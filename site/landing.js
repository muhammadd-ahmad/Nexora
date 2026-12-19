document.getElementById('year').textContent = new Date().getFullYear();
const toggle = document.getElementById('mobile-toggle');
const nav = document.getElementById('site-nav');
toggle.addEventListener('click',()=>{const open=nav.classList.toggle('open');toggle.setAttribute('aria-expanded',String(open));toggle.textContent=open?'✕':'☰'});
nav.querySelectorAll('a').forEach(a=>a.addEventListener('click',()=>{nav.classList.remove('open');toggle.setAttribute('aria-expanded','false');toggle.textContent='☰'}));


/* Inspired by the supplied interaction: horizontally draggable scanner panels and a
   floating DRAG pointer. Original Nexora graphics; no third-party Webflow code. */
(function initNexoraDragGallery(){
  const stage=document.querySelector('[data-drag-stage]');
  const viewport=document.querySelector('[data-drag-viewport]');
  const cursor=document.querySelector('[data-drag-cursor]');
  const counter=document.querySelector('[data-drag-count]');
  if(!stage||!viewport||!cursor||!counter)return;
  const slides=Array.from(viewport.querySelectorAll('.drag-gallery-panel'));
  if(!slides.length)return;
  const reduceMotion=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer=window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  let dragging=false, startX=0, startScroll=0, priorX=0, priorTime=0;
  let velocity=0, kineticFrame=0, lastFrame=0, scrollFrame=0;

  function currentIndex(){
    const r=viewport.getBoundingClientRect();
    const mid=r.left+r.width/2;
    let best=0,dist=Infinity;
    slides.forEach((el,i)=>{
      const cr=el.getBoundingClientRect();
      const delta=Math.abs(cr.left+cr.width/2-mid);
      if(delta<dist){dist=delta;best=i;}
    });
    return best;
  }
  function updateCounter(){
    counter.innerHTML=String(currentIndex()+1).padStart(2,'0')+' <span>/ '+String(slides.length).padStart(2,'0')+'</span>';
  }
  function scrollToPanel(index){
    const item=slides[Math.min(slides.length-1,Math.max(0,index))];
    const vr=viewport.getBoundingClientRect(),ir=item.getBoundingClientRect();
    const dest=viewport.scrollLeft+(ir.left-vr.left)-(vr.width-ir.width)/2;
    viewport.scrollTo({left:dest,behavior:reduceMotion?'auto':'smooth'});
  }
  function stopMomentum(){
    if(kineticFrame)cancelAnimationFrame(kineticFrame);
    kineticFrame=0;
    stage.classList.remove('is-kinetic');
  }
  function settle(){
    stopMomentum();
    scrollToPanel(currentIndex());
  }
  function advance(direction){
    stopMomentum();
    scrollToPanel(currentIndex()+direction);
  }
  stage.querySelectorAll('[data-drag-arrow]').forEach(button=>{
    button.addEventListener('click',()=>advance(Number(button.dataset.dragArrow)));
  });
  viewport.addEventListener('keydown',e=>{
    if(e.key!=='ArrowLeft'&&e.key!=='ArrowRight')return;
    e.preventDefault();
    advance(e.key==='ArrowRight'?1:-1);
  });
  viewport.addEventListener('scroll',()=>{
    if(scrollFrame)return;
    scrollFrame=requestAnimationFrame(()=>{scrollFrame=0;updateCounter();});
  },{passive:true});

  if(finePointer){
    stage.addEventListener('pointerenter',e=>{
      if(e.pointerType!=='mouse')return;
      stage.classList.add('is-hovered');
    });
    stage.addEventListener('pointermove',e=>{
      if(e.pointerType!=='mouse')return;
      const rect=stage.getBoundingClientRect();
      cursor.style.transform='translate3d('+(e.clientX-rect.left-39.5)+'px,'+(e.clientY-rect.top-39.5)+'px,0)';
      if(!dragging)return;
      const delta=e.clientX-startX;
      viewport.scrollLeft=startScroll-delta;
      const now=performance.now(),elapsed=Math.max(1,now-priorTime);
      velocity=Math.max(-3,Math.min(3,(priorX-e.clientX)/elapsed));
      priorX=e.clientX;priorTime=now;
    });
    stage.addEventListener('pointerleave',()=>{
      if(!dragging)stage.classList.remove('is-hovered');
    });
    viewport.addEventListener('pointerdown',e=>{
      if(e.pointerType!=='mouse'||e.button!==0)return;
      if(e.target.closest('button,a,input,textarea'))return;
      stopMomentum();
      dragging=true;startX=e.clientX;startScroll=viewport.scrollLeft;
      priorX=e.clientX;priorTime=performance.now();velocity=0;lastFrame=0;
      stage.classList.add('is-grabbing','is-hovered');
      viewport.setPointerCapture(e.pointerId);
      e.preventDefault();
    });
    function endDrag(e,canceled){
      if(!dragging)return;
      dragging=false;stage.classList.remove('is-grabbing');
      if(viewport.hasPointerCapture(e.pointerId))viewport.releasePointerCapture(e.pointerId);
      if(!stage.matches(':hover'))stage.classList.remove('is-hovered');
      if(canceled||reduceMotion||Math.abs(e.clientX-startX)<5){settle();return;}
      stage.classList.add('is-kinetic');
      lastFrame=performance.now();
      function move(now){
        const dt=Math.min(now-lastFrame,40);
        lastFrame=now;
        viewport.scrollLeft+=velocity*dt;
        velocity*=Math.pow(.89,dt/16);
        const max=viewport.scrollWidth-viewport.clientWidth;
        if(Math.abs(velocity)<.045||viewport.scrollLeft<=0||viewport.scrollLeft>=max){settle();return;}
        kineticFrame=requestAnimationFrame(move);
      }
      kineticFrame=requestAnimationFrame(move);
    }
    viewport.addEventListener('pointerup',e=>endDrag(e,false));
    viewport.addEventListener('pointercancel',e=>endDrag(e,true));
  }
  updateCounter();
})();
