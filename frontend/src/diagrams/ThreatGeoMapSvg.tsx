import React, { useState } from "react";
import { GeoIpLocation } from "../types/security";

interface Props {
  geoip: {
    geoip_configured: boolean;
    geoip_source: string;
    status_message: string;
    ip_summary: {
      total_unique_source_ips: number;
      private_or_local: number;
      documentation_test_net: number;
      public_routable: number;
      unresolved_public: number;
      resolved_locations: number;
    };
    locations: GeoIpLocation[];
  };
  onSelectIncident?: (incidentId: string) => void;
}

// Simplified clean continental outlines projected onto 800x380 equirectangular canvas
const CONTINENT_PATHS = [
  // North America
  "M 70 72 L 175 58 L 222 86 L 208 135 L 165 162 L 152 195 L 130 185 L 95 140 Z",
  // Greenland
  "M 238 30 L 295 25 L 308 58 L 260 66 Z",
  // South America
  "M 176 205 L 228 215 L 252 252 L 226 320 L 202 346 L 185 305 L 175 245 Z",
  // Europe
  "M 355 72 L 435 58 L 462 85 L 445 120 L 385 126 L 352 112 Z",
  // Africa
  "M 356 135 L 442 135 L 478 175 L 456 262 L 420 296 L 395 258 L 385 205 L 348 182 Z",
  // Asia
  "M 455 60 L 640 52 L 712 88 L 690 142 L 642 175 L 580 188 L 525 168 L 468 138 Z",
  // Indonesia / SE Asia arch
  "M 605 198 L 665 202 L 680 218 L 615 218 Z",
  // Australia
  "M 622 246 L 698 242 L 715 288 L 675 312 L 622 292 Z",
];

function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 800;
  const y = ((90 - lat) / 180) * 380;
  return { x, y };
}

export const ThreatGeoMapSvg: React.FC<Props> = ({ geoip, onSelectIncident }) => {
  const [selectedLoc, setSelectedLoc] = useState<GeoIpLocation | null>(null);
  const [hoveredLoc, setHoveredLoc] = useState<GeoIpLocation | null>(null);

  const activeLoc = hoveredLoc || selectedLoc;

  return (
    <div className="space-y-2.5">
      <div className="relative border border-[#D8DEE6] bg-[#F8FAFC] rounded overflow-hidden">
        <svg
          viewBox="0 0 800 380"
          className="w-full h-56 md:h-64 block select-none"
          role="img"
          aria-label="Geographic threat distribution map"
        >
          {/* Equirectangular graticule */}
          {[95, 190, 285].map((y) => (
            <line key={`lat-${y}`} x1="0" y1={y} x2="800" y2={y} stroke="#E2E8F0" strokeWidth="0.8" />
          ))}
          {[160, 320, 480, 640].map((x) => (
            <line key={`lon-${x}`} x1={x} y1="0" x2={x} y2="380" stroke="#E2E8F0" strokeWidth="0.8" />
          ))}

          {/* Continents */}
          {CONTINENT_PATHS.map((d, idx) => (
            <path key={idx} d={d} fill="#DCE3EC" stroke="#B8C4D4" strokeWidth="1" />
          ))}

          {/* Validated GeoIP markers only */}
          {geoip.locations.map((loc) => {
            const { x, y } = projectLonLat(loc.lon, loc.lat);
            const radius = Math.min(18, Math.max(5, 4 + Math.sqrt(loc.event_count) * 2.5));
            const hasDetection = loc.detected_event_count > 0;
            return (
              <g
                key={loc.ip}
                transform={`translate(${x}, ${y})`}
                className="cursor-pointer"
                onMouseEnter={() => setHoveredLoc(loc)}
                onMouseLeave={() => setHoveredLoc(null)}
                onClick={() => {
                  setSelectedLoc(loc);
                  if (loc.incident_ids.length > 0 && onSelectIncident) {
                    onSelectIncident(loc.incident_ids[0]);
                  }
                }}
              >
                <circle
                  r={radius + 3}
                  fill={hasDetection ? "rgba(185, 28, 28, 0.18)" : "rgba(37, 87, 138, 0.18)"}
                />
                <circle
                  r={radius}
                  fill={hasDetection ? "#B91C1C" : "#25578A"}
                  stroke="#FFFFFF"
                  strokeWidth="1.2"
                />
              </g>
            );
          })}
        </svg>

        {geoip.locations.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center p-4 bg-white/75 backdrop-blur-[1px]">
            <div className="max-w-md border border-[#D8DEE6] bg-white px-4 py-3 rounded text-center space-y-1">
              <div className="text-xs font-semibold text-[#0F1E36]">
                No Validated Public GeoIP Coordinates Available
              </div>
              <p className="text-[11px] text-slate-600 leading-relaxed">{geoip.status_message}</p>
            </div>
          </div>
        )}

        {activeLoc && (
          <div className="absolute bottom-2 left-2 bg-white/95 border border-[#D8DEE6] rounded px-3 py-2 text-[11px] shadow-sm space-y-0.5">
            <div className="font-mono font-semibold text-[#0F1E36]">
              {activeLoc.ip} • {activeLoc.country}
              {activeLoc.region ? ` (${activeLoc.region})` : ""}
            </div>
            <div className="text-slate-600">
              Events: <strong>{activeLoc.event_count}</strong> ({activeLoc.detected_event_count} detected) • Approximate GeoIP
            </div>
            {activeLoc.incident_ids.length > 0 && (
              <div className="font-mono text-[#25578A]">
                Incidents: {activeLoc.incident_ids.join(", ")}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Honest IP Scope Breakdown Bar */}
      <div className="grid grid-cols-4 gap-2 text-[11px]">
        <div className="px-2.5 py-1.5 bg-slate-50 border border-[#D8DEE6] rounded">
          <div className="text-slate-500">Unique Source IPs</div>
          <div className="font-mono font-semibold text-[#0F1E36]">{geoip.ip_summary.total_unique_source_ips}</div>
        </div>
        <div className="px-2.5 py-1.5 bg-slate-50 border border-[#D8DEE6] rounded">
          <div className="text-slate-500">Private / RFC1918</div>
          <div className="font-mono font-semibold text-slate-700">{geoip.ip_summary.private_or_local}</div>
        </div>
        <div className="px-2.5 py-1.5 bg-slate-50 border border-[#D8DEE6] rounded">
          <div className="text-slate-500">Test-Net / Lab IPs</div>
          <div className="font-mono font-semibold text-slate-700">{geoip.ip_summary.documentation_test_net}</div>
        </div>
        <div className="px-2.5 py-1.5 bg-slate-50 border border-[#D8DEE6] rounded">
          <div className="text-slate-500">GeoIP Resolved</div>
          <div className="font-mono font-semibold text-[#25578A]">{geoip.ip_summary.resolved_locations}</div>
        </div>
      </div>
    </div>
  );
};
