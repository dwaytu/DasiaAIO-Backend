use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeofenceVertex {
    pub latitude: f64,
    pub longitude: f64,
}

pub(crate) fn tracking_accuracy_mode() -> String {
    std::env::var("TRACKING_ACCURACY_MODE")
        .unwrap_or_else(|_| "balanced".to_string())
        .to_lowercase()
}

pub(crate) fn required_accuracy_meters() -> f64 {
    if let Some(value) = std::env::var("TRACKING_REQUIRED_ACCURACY_METERS")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return value;
    }

    if tracking_accuracy_mode() == "balanced" {
        35.0
    } else {
        20.0
    }
}

pub(crate) fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let earth_radius_km = 6371.0_f64;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    earth_radius_km * c
}

pub(crate) fn point_in_polygon(latitude: f64, longitude: f64, vertices: &[GeofenceVertex]) -> bool {
    if vertices.len() < 3 {
        return false;
    }

    let mut inside = false;
    let mut prev_idx = vertices.len() - 1;

    for (idx, vertex) in vertices.iter().enumerate() {
        let prev = &vertices[prev_idx];
        let intersect = ((vertex.longitude > longitude) != (prev.longitude > longitude))
            && (latitude
                < (prev.latitude - vertex.latitude) * (longitude - vertex.longitude)
                    / (prev.longitude - vertex.longitude)
                    + vertex.latitude);

        if intersect {
            inside = !inside;
        }

        prev_idx = idx;
    }

    inside
}

pub(crate) fn parse_polygon_points(
    value: Option<serde_json::Value>,
) -> Option<Vec<GeofenceVertex>> {
    value.and_then(|raw| serde_json::from_value::<Vec<GeofenceVertex>>(raw).ok())
}

#[cfg(test)]
mod tests {
    use super::{haversine_km, parse_polygon_points, point_in_polygon, GeofenceVertex};
    use serde_json::json;

    #[test]
    fn sloped_geofence_edges_work_in_either_winding_order() {
        let mut vertices =
            [(0.0, 0.0), (2.0, 1.0), (0.0, 2.0)].map(|(latitude, longitude)| GeofenceVertex {
                latitude,
                longitude,
            });
        for _ in 0..2 {
            assert!(point_in_polygon(0.8, 0.6, &vertices));
            assert!(!point_in_polygon(1.6, 0.6, &vertices));
            vertices.reverse();
        }
    }

    #[test]
    fn geofence_geometry_handles_distance_and_incomplete_polygons() {
        let distance = haversine_km(0.0, 0.0, 1.0, 0.0);
        assert!((111.0..=112.0).contains(&distance));
        let short_polygon =
            parse_polygon_points(Some(json!([{ "latitude": 1.0, "longitude": 2.0 }])))
                .expect("valid coordinate");
        assert!(!point_in_polygon(1.0, 2.0, &short_polygon));
        assert!(parse_polygon_points(Some(json!([{ "latitude": "invalid" }]))).is_none());
    }
}
