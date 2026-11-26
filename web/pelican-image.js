const rasterTypes = new Set(['png', 'jpeg', 'jpg', 'webp', 'gif']);

function sanitizeSVG(markup) {
  const fence = String.fromCharCode(96).repeat(3);
  let svg = String(markup || '').replace(new RegExp(fence + '(?:svg|xml)?\\s*', 'gi'), '').replaceAll(fence, '').trim();
  const start = svg.search(/<svg\b/i);
  const end = svg.toLowerCase().lastIndexOf('</svg>');
  if (start < 0 || end < start) return '';
  return svg.slice(start, end + 6)
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<(script|foreignObject|iframe|object|embed)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '')
    .replace(/<(script|foreignObject|iframe|object|embed)\b[^>]*\/\s*>/gi, '')
    .replace(/\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/\s+(?:href|xlink:href)\s*=\s*(?:"(?!#)[^"]*"|'(?!#)[^']*'|(?:https?:|javascript:|data:)[^\s>]+)/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, '')
    .replace(/\s+style\s*=\s*(?:"[^"]*"|'[^']*')/gi, '');
}

export function pelicanImage(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  const dataImage = text.match(/(?:!\[[^\]]*\]\()?<?(data:image\/(?:png|jpeg|jpg|webp|gif);base64,[a-z0-9+/=]+)>?\)?/i);
  if (dataImage) {
    const mime = dataImage[1].match(/^data:image\/([^;]+)/i)?.[1]?.toLowerCase();
    if (mime && rasterTypes.has(mime)) return dataImage[1];
  }
  const svg = sanitizeSVG(text);
  return svg ? 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg) : null;
}
