import { Link, NavLink } from "react-router-dom";
import {
  ShieldAlert,
  LayoutDashboard,
  FolderSearch2,
  History,
  ScanSearch,
  ArrowUpRight,
} from "lucide-react";

function Navbar() {
  return (
    <header className="navbar">
      <Link to="/" className="brand">
        <div className="brand-icon">
          <ShieldAlert size={22} />
        </div>

        <div>
          <div className="brand-name">
            CLICKBAIT
          </div>

          <div className="brand-tagline">
            Don't Guess. Verify.
          </div>
        </div>
      </Link>

      <nav className="nav-links">
        <NavLink
          to="/analyze"
          className={({ isActive }) =>
            `nav-link ${isActive ? "active" : ""}`
          }
        >
          <ScanSearch size={16} />
          Analyze
        </NavLink>

        <NavLink
          to="/dashboard"
          className={({ isActive }) =>
            `nav-link ${isActive ? "active" : ""}`
          }
        >
          <LayoutDashboard size={16} />
          Dashboard
        </NavLink>

        <NavLink
          to="/investigations"
          className={({ isActive }) =>
            `nav-link ${isActive ? "active" : ""}`
          }
        >
          <FolderSearch2 size={16} />
          Investigations
        </NavLink>

        <NavLink
          to="/history"
          className={({ isActive }) =>
            `nav-link ${isActive ? "active" : ""}`
          }
        >
          <History size={16} />
          History
        </NavLink>
      </nav>

      <div className="nav-actions">
        <Link to="/analyze" className="primary-button small-nav-cta">
          Analyze an Email
          <ArrowUpRight size={14} />
        </Link>
      </div>
    </header>
  );
}

export default Navbar;