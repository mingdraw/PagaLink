//! The SVGs inherit `fill` for the accent and use `currentColor` for the main ink.
use super::{Colors, icon};
use gpui_kit::{AnyElement, IntoElement, RenderImage, Styled, SvgRenderer, img, px};
use pagalink_contracts::Protocol;
use std::sync::{Arc, OnceLock};

struct Logo {
    plugin_id: &'static str,
    svg: &'static str,
    inks: [[u32; 2]; 2],
    images: [OnceLock<Arc<RenderImage>>; 2],
}

impl Logo {
    const fn new(
        plugin_id: &'static str,
        svg: &'static str,
        light: [u32; 2],
        dark: [u32; 2],
    ) -> Self {
        Self {
            plugin_id,
            svg,
            inks: [light, dark],
            images: [OnceLock::new(), OnceLock::new()],
        }
    }

    fn image(&self, dark: bool) -> Arc<RenderImage> {
        let index = usize::from(dark);
        self.images[index]
            .get_or_init(|| {
                let [main, accent] = self.inks[index];
                let svg = self.svg.replacen(
                    "<svg",
                    &format!(r##"<svg color="#{main:06x}" fill="#{accent:06x}""##),
                    1,
                );
                // GPUI's svg() paints a single alpha mask. Keep both inks at 2x
                // resolution and reuse the decoded frame across windows and sizes.
                SvgRenderer::new(Arc::new(()))
                    .render_single_frame(svg.as_bytes(), 1.)
                    .expect("valid embedded VPN icon")
            })
            .clone()
    }
}

static LOGOS: [Logo; 7] = [
    Logo::new(
        "atrust",
        include_str!("../../assets/vpn/atrust.svg"),
        [0x0876d9, 0x00a586],
        [0x61bcff, 0x34e1b3],
    ),
    Logo::new(
        "easyconnect",
        include_str!("../../assets/vpn/easyconnect.svg"),
        [0x087eef, 0x5ea718],
        [0x48baff, 0x8be252],
    ),
    Logo::new(
        "forticlient",
        include_str!("../../assets/vpn/forticlient.svg"),
        [0x1764ba, 0x114879],
        [0x5aabff, 0x94caff],
    ),
    Logo::new(
        "anyconnect",
        include_str!("../../assets/vpn/anyconnect.svg"),
        [0x0075b2, 0x7fa827],
        [0x49bdff, 0xb2dc48],
    ),
    Logo::new(
        "tailscale",
        include_str!("../../assets/vpn/tailscale.svg"),
        [0x202630, 0x586272],
        [0xf4f7fc, 0xa7b1c2],
    ),
    Logo::new(
        "pagagateway",
        include_str!("../../assets/vpn/pagagateway.svg"),
        [0x384fe0, 0x00a9ae],
        [0x8d9dff, 0x38ebd4],
    ),
    Logo::new(
        "mihomo",
        include_str!("../../assets/vpn/mihomo.svg"),
        [0x1388cd, 0xd3780c],
        [0x62cfff, 0xffb557],
    ),
];

fn logo_for(protocol: Protocol) -> Option<&'static Logo> {
    let id = protocol.plugin().id;
    LOGOS.iter().find(|logo| logo.plugin_id == id)
}

pub(crate) fn protocol_icon(protocol: Protocol, size: f32, c: Colors) -> AnyElement {
    if let Some(logo) = logo_for(protocol) {
        return img(logo.image(c.dark))
            .size(px(size))
            .flex_none()
            .into_any_element();
    }
    if protocol == Protocol::DemoB {
        icon("server", size, c.violet).into_any_element()
    } else {
        icon("database", size, c.cyan).into_any_element()
    }
}

#[test]
fn every_supported_vpn_has_a_distinct_recolorable_mark() {
    for &protocol in Protocol::SUPPORTED {
        assert!(logo_for(protocol).is_some(), "missing {protocol:?} icon");
    }
    let mut ids = std::collections::HashSet::new();
    let mut shapes = std::collections::HashSet::new();
    for logo in &LOGOS {
        let id = logo.plugin_id;
        assert!(ids.insert(id), "duplicate {id} icon");
        let light = logo.image(false);
        let dark = logo.image(true);
        let alpha = |image: &RenderImage| {
            image
                .as_bytes(0)
                .unwrap()
                .as_chunks::<4>()
                .0
                .iter()
                .map(|px| px[3])
                .collect::<Vec<_>>()
        };
        let mask = alpha(&light);
        assert!(mask.contains(&0) && mask.contains(&255), "{id}");
        assert_eq!(mask, alpha(&dark), "theme changed {id} geometry");
        assert!(shapes.insert(mask), "duplicate {id} silhouette");
        assert_ne!(light.as_bytes(0), dark.as_bytes(0), "missing {id} tint");
    }
}
