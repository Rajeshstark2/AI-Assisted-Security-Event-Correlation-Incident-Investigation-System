import React from "react";

interface IconProps {
  className?: string;
}

/**
 * Architectural cybersecurity mark: geometric shield containing structured log-audit bars
 * and security lock crest. Pure line-based SVG, zero nodes/sparkles.
 */
export const SystemBrandMark: React.FC<IconProps> = ({ className = "w-6 h-6" }) => (
  <svg viewBox="0 0 28 28" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M14 2.5L23.5 6.2V13.8C23.5 19.3 19.4 23.6 14 25.5C8.6 23.6 4.5 19.3 4.5 13.8V6.2L14 2.5Z" />
    <path d="M9.5 10.5H18.5" />
    <path d="M9.5 14H18.5" />
    <path d="M11 17.5H17" />
    <path d="M14 6.5V8.5" />
  </svg>
);

/**
 * Original line-based SVG symbols required by the research instrument design specification:
 * Event source, Endpoint, Server, Network, Authentication, Detection,
 * Correlation, Incident, Evidence, Timeline, Report, Database.
 */

export const EventSourceIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M4 6h16M4 12h10M4 18h7" />
    <circle cx="18" cy="15" r="3.5" />
    <path d="M18 13.5v3M16.5 15h3" />
  </svg>
);

export const EndpointIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <rect x="3" y="4" width="18" height="12" rx="1.5" />
    <path d="M2 19h20M9 16v3M15 16v3" />
    <path d="M7 9l2.5 2L7 13M11.5 13H15" />
  </svg>
);

export const ServerIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <rect x="3" y="3" width="18" height="7" rx="1" />
    <rect x="3" y="14" width="18" height="7" rx="1" />
    <circle cx="7" cy="6.5" r="0.8" fill="currentColor" />
    <circle cx="7" cy="17.5" r="0.8" fill="currentColor" />
    <path d="M11 6.5h6M11 17.5h6" />
  </svg>
);

export const NetworkIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <circle cx="12" cy="5" r="2.2" />
    <circle cx="5.5" cy="18" r="2.2" />
    <circle cx="18.5" cy="18" r="2.2" />
    <path d="M12 7.2V12M12 12L6.8 16.2M12 12l5.2 4.2" />
  </svg>
);

export const AuthenticationIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <circle cx="9" cy="10" r="4" />
    <path d="M12.5 12.2L20 12.2M17 12.2v3M20 12.2v2.2" />
    <path d="M3 19c1.2-2.2 3.3-3.2 6-3.2" />
  </svg>
);

export const DetectionIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M12 3l8 4v5c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V7l8-4z" />
    <path d="M12 8.5v4.5M12 16h.01" />
  </svg>
);

export const CorrelationIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <circle cx="6" cy="6" r="2.3" />
    <circle cx="18" cy="6" r="2.3" />
    <circle cx="12" cy="18" r="2.3" />
    <path d="M8.3 6h7.4M7.2 8l3.6 7.8M16.8 8l-3.6 7.8" />
  </svg>
);

export const IncidentIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M12 3.5L21 19.5H3L12 3.5z" />
    <path d="M12 9.5v4.5M12 16.8h.01" />
  </svg>
);

export const EvidenceIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <circle cx="10.5" cy="10.5" r="6" />
    <path d="M15 15l5.5 5.5" />
    <path d="M8.5 10.5h4M10.5 8.5v4" />
  </svg>
);

export const TimelineIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M5 4v16" />
    <circle cx="5" cy="7" r="1.5" fill="currentColor" />
    <circle cx="5" cy="12" r="1.5" fill="currentColor" />
    <circle cx="5" cy="17" r="1.5" fill="currentColor" />
    <path d="M9 7h10M9 12h7M9 17h11" />
  </svg>
);

export const ReportIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M6 3h9l4 4v14H6V3z" />
    <path d="M15 3v4h4M9 11h7M9 14.5h7M9 18h4" />
  </svg>
);

export const DatabaseIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <ellipse cx="12" cy="5.5" rx="7.5" ry="2.5" />
    <path d="M4.5 5.5v13c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5v-13" />
    <path d="M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5" />
  </svg>
);

export const MitreIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <rect x="3" y="4" width="18" height="16" rx="1" />
    <path d="M9 4v16M15 4v16M3 10h18M3 15h18" />
  </svg>
);

export const ModelIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <path d="M4 19V5M4 19h16" />
    <path d="M7.5 15l3.5-4.5 3 2.5 4.5-6" />
  </svg>
);

export const AssistantIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <rect x="3" y="4" width="18" height="13" rx="1.5" />
    <path d="M8 20l3-3h10" />
    <path d="M7 9.5h10M7 13h6" />
  </svg>
);

export const SettingsIcon: React.FC<IconProps> = ({ className = "w-4 h-4" }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <circle cx="12" cy="12" r="3" />
    <path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M18.4 5.6l-1.8 1.8M7.4 16.6l-1.8 1.8" />
  </svg>
);
