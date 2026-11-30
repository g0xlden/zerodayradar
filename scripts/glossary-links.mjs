const terms = new Map([
  ['cve', 'cve'],
  ['cvss', 'cvss'],
  ['kev', 'kev'],
  ['ioc', 'ioc'],
  ['patch', 'patch'],
  ['exploit', 'exploit'],
  ['rce', 'rce'],
  ['bypass', 'bypass'],
  ['ssl vpn', 'ssl-vpn'],
]);

export function glossaryLinks() {
  return (tree) => {
    const seen = new Set();
    function walk(node) {
      if (
        !node.children ||
        ['link', 'linkReference', 'code', 'inlineCode'].includes(node.type)
      )
        return;
      node.children = node.children.flatMap((child) => {
        if (child.type !== 'text') {
          walk(child);
          return [child];
        }
        const parts = [];
        let offset = 0;
        for (const match of child.value.matchAll(
          /\b(CVE|CVSS|KEV|IOC|patch|exploit|RCE|bypass|SSL VPN)\b/gi,
        )) {
          const key = match[0].toLowerCase();
          if (seen.has(key)) continue;
          seen.add(key);
          if (match.index > offset)
            parts.push({
              type: 'text',
              value: child.value.slice(offset, match.index),
            });
          parts.push({
            type: 'link',
            url: `/zerodayradar/glosario/#${terms.get(key)}`,
            children: [{ type: 'text', value: match[0] }],
          });
          offset = match.index + match[0].length;
        }
        if (offset < child.value.length)
          parts.push({ type: 'text', value: child.value.slice(offset) });
        return parts;
      });
    }
    walk(tree);
  };
}
