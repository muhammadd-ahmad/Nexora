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


/* Nexora security-awareness sequence. Scroll entrance, 3D crossfades and swipe.
   Motion respects prefers-reduced-motion; no autoplay for important advice. */
(function initCyberAwareness(){
 const section=document.querySelector('.nexora-cyber-lesson');
 if(!section)return;
 const deck=section.querySelector('[data-cyber-deck]');
 const slides=Array.from(section.querySelectorAll('[data-cyber-tip]'));
 const counter=section.querySelector('[data-cyber-count]');
 const progress=section.querySelector('[data-cyber-progress]');
 const prev=section.querySelector('[data-cyber-prev]');
 const next=section.querySelector('[data-cyber-next]');
 const bg=section.querySelector('.cyber-lesson-bg');
 if(!deck||slides.length!==5||!counter||!progress||!prev||!next)return;
 const reduced=window.matchMedia('(prefers-reduced-motion: reduce)');
 let index=0, gestureStart=null, parallaxPending=false;
 function setActive(i){
  index=(i+slides.length)%slides.length;
  slides.forEach((card,n)=>{
   const active=n===index;
   card.classList.toggle('is-active',active);
   card.classList.toggle('is-before',n<index);
   card.classList.toggle('is-next',n>index);
   card.setAttribute('aria-hidden',String(!active));
   if('inert' in card)card.inert=!active;
  });
  counter.textContent=String(index+1).padStart(2,'0')+' / '+String(slides.length).padStart(2,'0');
  progress.style.width=((index+1)/slides.length*100)+'%';
 }
 prev.addEventListener('click',()=>setActive(index-1));
 next.addEventListener('click',()=>setActive(index+1));
 deck.addEventListener('keydown',event=>{
  if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  event.preventDefault();
  if(event.key==='Home')setActive(0);
  else if(event.key==='End')setActive(slides.length-1);
  else setActive(index+(event.key==='ArrowRight'?1:-1));
 });
 deck.addEventListener('pointerdown',event=>{
  if(event.target.closest('button,a'))return;
  if(event.pointerType==='mouse'&&event.button!==0)return;
  gestureStart={x:event.clientX,y:event.clientY,id:event.pointerId};
 },{passive:true});
 deck.addEventListener('pointerup',event=>{
  if(!gestureStart||gestureStart.id!==event.pointerId)return;
  const dx=event.clientX-gestureStart.x,dy=event.clientY-gestureStart.y;
  gestureStart=null;
  if(Math.abs(dx)>55&&Math.abs(dx)>Math.abs(dy)*1.35)setActive(index+(dx<0?1:-1));
 });
 deck.addEventListener('pointercancel',()=>{gestureStart=null;});
 setActive(0);

 const reveals=section.querySelectorAll('[data-cyber-reveal]');
 if(!reduced.matches&&'IntersectionObserver' in window){
  const observer=new IntersectionObserver((entries)=>{
   entries.forEach(entry=>{
    if(entry.isIntersecting){entry.target.classList.add('is-shown');observer.unobserve(entry.target)}
   });
  },{threshold:.12});
  reveals.forEach(el=>observer.observe(el));
 } else reveals.forEach(el=>el.classList.add('is-shown'));

 function parallax(){
  parallaxPending=false;
  if(reduced.matches||!bg)return;
  const rect=section.getBoundingClientRect();
  if(rect.bottom<0||rect.top>window.innerHeight)return;
  const move=Math.max(-24,Math.min(24,-rect.top*.05));
  bg.style.transform='translate3d(0,'+move.toFixed(1)+'px,0) scale(1.05)';
 }
 if(bg&&!reduced.matches){
  window.addEventListener('scroll',()=>{
   if(parallaxPending)return;
   parallaxPending=true;
   window.requestAnimationFrame(parallax);
  },{passive:true});
 }
})();
