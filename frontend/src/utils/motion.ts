/**
 * 动效工具（选型裁决：零动画库——CSS transition + Web Animations API；
 * unslop SKILL §9 准则：只 transition 具名属性、单一缓动、入场一次、数字用 tween、
 * 全部 prefers-reduced-motion 守卫；明确不用 GSAP/motion）。
 */

/** 全局唯一缓动 = cubicOut（brand.md §5；CSS 侧用同名 --nx-ease） */
export type Easing = (t: number) => number
export const CUBIC_OUT: Easing = (t) => 1 - Math.pow(1 - t, 3)

export function prefersReducedMotion(): boolean {
  return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
}

/**
 * 数字补间（“变化数字用 tween”——unslop:175）。rAF + cubicOut；
 * reduced-motion 或 from==to 时直接落终值。只写文本内容，不动布局属性。
 */
export function tweenNumber(
  set: (v: number) => void,
  from: number,
  to: number,
  durationMs = 240,
): () => void {
  if (prefersReducedMotion() || from === to || !Number.isFinite(from) || !Number.isFinite(to)) {
    set(to)
    return () => {}
  }
  let raf = 0
  const t0 = performance.now()
  const step = (now: number) => {
    const p = Math.min(1, (now - t0) / durationMs)
    set(from + (to - from) * CUBIC_OUT(p))
    if (p < 1) raf = requestAnimationFrame(step)
  }
  raf = requestAnimationFrame(step)
  return () => cancelAnimationFrame(raf)
}

/**
 * 导航进度条（承接原版 iView LoadingBar 语义，docs §A2）：
 * WAAPI 只动画 transform:scaleX（禁止动画 width/top——unslop:172），
 * 唯一持续循环面=导航进行时；结束收尾一次即静止。
 */
class LoadingBar {
  private el: HTMLDivElement | null = null
  private anim: Animation | null = null

  private ensure(): HTMLDivElement | null {
    if (this.el) return this.el
    if (prefersReducedMotion()) return null
    const el = document.createElement('div')
    el.setAttribute('aria-hidden', 'true')
    el.style.cssText = [
      'position:fixed', 'top:0', 'left:0', 'right:0', 'height:2px',
      'background:#2E5BFF', 'z-index:3000', 'transform-origin:0 0',
      'transform:scaleX(0)', 'pointer-events:none',
    ].join(';')
    document.body.appendChild(el)
    this.el = el
    return el
  }

  start() {
    const el = this.ensure()
    if (!el) return
    this.anim?.cancel()
    this.anim = el.animate(
      [
        { transform: 'scaleX(0)', opacity: 1 },
        { transform: 'scaleX(0.82)', opacity: 1 },
      ],
      { duration: 12000, easing: 'linear', fill: 'forwards' },
    )
  }

  done() {
    const el = this.el
    if (!el) return
    this.anim?.cancel()
    const cur = (el.style.transform.match(/scaleX\(([\d.]+)\)/) || [, '0'])[1]
    const a = el.animate(
      [
        { transform: `scaleX(${cur})`, opacity: 1 },
        { transform: 'scaleX(1)', opacity: 1 },
        { transform: 'scaleX(1)', opacity: 0 },
      ],
      { duration: 240, easing: 'cubic-bezier(0.33,1,0.68,1)', fill: 'forwards' },
    )
    a.onfinish = () => {
      if (this.el) this.el.style.transform = 'scaleX(0)'
    }
  }
}

export const loadingBar = new LoadingBar()
