import { parseMarkdown, type Inline } from "./markdown";

function InlineText({ parts }: { parts: Inline[] }) {
  return parts.map((part, i) => {
    if (part.type === "text") return part.text;
    const Tag = part.type;
    return <Tag key={i}>{part.text}</Tag>;
  });
}

export function Markdown({ source }: { source: string }) {
  return parseMarkdown(source).map((block, i) => {
    switch (block.type) {
      case "heading":
        return <h3 key={i}><InlineText parts={block.content} /></h3>;
      case "paragraph":
        return <p key={i}><InlineText parts={block.content} /></p>;
      case "code":
        return <pre key={i}>{block.text}</pre>;
      case "list": {
        const items = block.items.map((item, j) => <li key={j}><InlineText parts={item} /></li>);
        return block.ordered
          ? <ol key={i} start={block.start}>{items}</ol>
          : <ul key={i}>{items}</ul>;
      }
    }
  });
}
