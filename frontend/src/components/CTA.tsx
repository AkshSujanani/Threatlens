import { Link } from 'react-router-dom'
import { Icon } from './Icon'
import { useReveal } from '../hooks/useReveal'
import { ROUTES } from '../data/site'
import './CTA.css'

export function CTA() {
  const { ref, visible } = useReveal<HTMLDivElement>()

  return (
    <section className="tl-section tl-section--tight tl-cta" aria-labelledby="tl-cta-title">
      <div className="tl-shell">
        <div className={`tl-cta__panel tl-reveal${visible ? ' is-visible' : ''}`} ref={ref}>
          <div className="tl-cta__glow" aria-hidden="true" />

          <span className="tl-kicker">
            <span className="tl-kicker__dot" aria-hidden="true" />
            Get access
          </span>

          <h2 className="tl-cta__title" id="tl-cta-title">
            Start Monitoring with ThreatLens
          </h2>

          <p className="tl-cta__lead">
            Sign in to review findings from your monitored assets. Accounts are created by an
            administrator.
          </p>

          <div className="tl-cta__actions">
            <Link to={ROUTES.login} className="tl-btn tl-btn--lg tl-btn--primary">
              Log In
              <Icon name="arrow-right" size={17} />
            </Link>
          </div>
        </div>
      </div>
    </section>
  )
}
