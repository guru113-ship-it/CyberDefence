import React, { Fragment, useEffect, useMemo, useState } from 'react';
import { MapContainer, TileLayer, CircleMarker, Polyline, Tooltip } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';

const TARGET = { lat: 12.9716, lon: 77.5946 };
const ATTACKS_ENDPOINT = `${process.env.REACT_APP_BACKEND_URL || 'http://localhost:4000'}/api/attacks`;

function normalizeAttack(attack, index) {
  const lat = Number(attack?.lat ?? attack?.srcLat);
  const lon = Number(attack?.lon ?? attack?.srcLon);

  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    return null;
  }

  return {
    id: attack?.id ?? attack?.event_id ?? `${attack?.ip || 'attack'}-${lat}-${lon}-${index}`,
    ip: attack?.ip,
    country: attack?.country ?? attack?.geo?.src?.country ?? 'Unknown',
    threat: attack?.threat ?? attack?.severity ?? 'medium',
    lat,
    lon,
  };
}

export default function AttackMap({ attacks = [] }) {
  const [fetchedAttacks, setFetchedAttacks] = useState([]);

  useEffect(() => {
    const controller = new AbortController();

    const loadAttacks = async () => {
      try {
        const response = await fetch(ATTACKS_ENDPOINT, { signal: controller.signal });
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (Array.isArray(data)) {
          setFetchedAttacks(data);
        }
      } catch (error) {
        if (error?.name !== 'AbortError') {
          setFetchedAttacks([]);
        }
      }
    };

    loadAttacks();
    return () => controller.abort();
  }, []);

  const allAttacks = useMemo(() => {
    const combined = [...fetchedAttacks, ...attacks];
    return combined
      .map(normalizeAttack)
      .filter(Boolean);
  }, [fetchedAttacks, attacks]);

  return (
    <div className="cyber-panel" style={{ padding: '14px 18px', height: 'calc(100vh - 210px)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
        <div>
          <span style={{ fontFamily: 'Orbitron', fontSize: 11, color: '#06b6d4', letterSpacing: '0.1em' }}>GLOBAL ATTACK MAP</span>
          <span style={{ marginLeft: 12, fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#38bdf8' }}>REAL-TIME THREAT VISUALIZATION</span>
        </div>
      </div>

      <div style={{ position: 'relative', height: 'calc(100% - 28px)', borderRadius: 3, overflow: 'hidden', border: '1px solid rgba(14,77,107,0.4)' }}>
        <MapContainer
          center={[20, 0]}
          zoom={2}
          minZoom={2}
          scrollWheelZoom
          attributionControl={false}
          style={{ height: '100%', width: '100%' }}
        >
          <TileLayer url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png" />

          <CircleMarker
            center={[TARGET.lat, TARGET.lon]}
            radius={8}
            pathOptions={{ color: '#10b981', fillColor: '#10b981', fillOpacity: 0.9 }}
          />

          {allAttacks.map((attack, index) => (
            <Fragment key={attack.id || index}>
              <CircleMarker
                center={[attack.lat, attack.lon]}
                radius={5}
                pathOptions={{ color: '#ef4444', fillColor: '#ef4444', fillOpacity: 0.85 }}
              >
                <Tooltip direction="top" offset={[0, -6]} opacity={0.9} sticky>
                  <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 11 }}>
                    <div>IP: {attack.ip || 'Unknown'}</div>
                    <div>Location: {attack.country || 'Unknown'}</div>
                    <div>Threat: {String(attack.threat || 'medium').toUpperCase()}</div>
                  </div>
                </Tooltip>
              </CircleMarker>
              <Polyline
                positions={[[attack.lat, attack.lon], [TARGET.lat, TARGET.lon]]}
                pathOptions={{ color: '#ef4444', weight: 1.2, opacity: 0.8 }}
              />
            </Fragment>
          ))}
        </MapContainer>
      </div>
    </div>
  );
}
