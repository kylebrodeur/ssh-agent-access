/**
 * Offline Block Kit lint. Slack's Web API answers 200 OK for invalid Block Kit
 * payloads, so a bad card renders as nothing and no error ever surfaces. This
 * lint is the only check that reliably catches them; run it before every send.
 *
 * Limits and the shipped block/element set come from the Slack block
 * reference, checked 2026-12-17. An unknown type is a finding, not an
 * exception: when Slack ships a new type it gets added to the shipped set here
 * deliberately, with a new check date.
 *
 * Returns `[{ path, rule, message }]`, empty when the blocks are clean. `path`
 * is JSON-pointer-ish: `blocks[3].elements[1]`.
 */

const BLOCK_LIMITS = { message: 50, modal: 100, home: 100 };
const KNOWN_BLOCK_TYPES = new Set([
  "header", "section", "context", "actions", "divider",
  "image", "file", "rich_text", "video", "input",
]);
const KNOWN_ELEMENT_TYPES = new Set([
  "button", "overflow", "static_select", "datepicker", "timepicker",
  "datetimepicker", "checkboxes", "radio_buttons", "plain_text_input",
  "multi_static_select", "image",
]);
const KNOWN_TEXT_TYPES = new Set(["plain_text", "mrkdwn"]);

export function lintBlocks(blocks, { surface = "message" } = {}) {
  const findings = [];
  const at = (path, rule, message) => findings.push({ path, rule, message });

  const checkText = (text, path, rule, limit) => {
    if (typeof text?.text !== "string") return;
    if (text.text.length > limit) at(path, rule, `text is ${text.text.length} chars (limit ${limit})`);
  };
  const checkTextType = (text, path) => {
    if (text && typeof text === "object" && !KNOWN_TEXT_TYPES.has(text.type)) {
      at(path, "text-type", `text type "${text.type}" is neither plain_text nor mrkdwn`);
    }
  };

  if (blocks.length > BLOCK_LIMITS[surface]) {
    at("blocks", "block-count", `${blocks.length} blocks (limit ${BLOCK_LIMITS[surface]} on a ${surface})`);
  }

  blocks.forEach((block, i) => {
    const path = `blocks[${i}]`;
    if (!KNOWN_BLOCK_TYPES.has(block?.type)) {
      at(path, "unknown-type", `block type "${block?.type}" is not in the shipped set`);
      return;
    }
    if (block.block_id !== undefined && String(block.block_id).length > 255) {
      at(`${path}.block_id`, "block-id", `block_id is ${String(block.block_id).length} chars (limit 255)`);
    }

    if (block.type === "header") {
      checkTextType(block.text, `${path}.text`);
      if (block.text?.type !== "plain_text") {
        at(`${path}.text`, "header-text", "header text must be plain_text");
      }
      checkText(block.text, `${path}.text`, "header-text", 150);
    }

    if (block.type === "section") {
      if (block.text === undefined && block.fields === undefined) {
        at(path, "section-needs-text-or-fields", "section needs a text or a fields object");
      }
      if (block.text !== undefined) {
        checkTextType(block.text, `${path}.text`);
        checkText(block.text, `${path}.text`, "section-text", 3000);
      }
      if (block.fields !== undefined) {
        if (block.fields.length > 10) {
          at(`${path}.fields`, "section-fields", `${block.fields.length} fields (limit 10)`);
        }
        block.fields.forEach((field, j) => {
          checkTextType(field, `${path}.fields[${j}]`);
          checkText(field, `${path}.fields[${j}]`, "section-fields", 2000);
        });
      }
    }

    if (block.type === "context") {
      if (block.elements.length > 10) {
        at(`${path}.elements`, "context-elements", `${block.elements.length} elements (limit 10)`);
      }
      block.elements.forEach((el, j) => {
        checkTextType(el, `${path}.elements[${j}]`);
        checkText(el, `${path}.elements[${j}]`, "context-elements", 3000);
      });
    }

    if (block.type === "actions") {
      if (block.elements.length > 25) {
        at(`${path}.elements`, "actions-elements", `${block.elements.length} elements (limit 25)`);
      }
      block.elements.forEach((el, j) => {
        const ePath = `${path}.elements[${j}]`;
        if (!KNOWN_ELEMENT_TYPES.has(el?.type)) {
          at(ePath, "unknown-type", `element type "${el?.type}" is not in the shipped set`);
          return;
        }
        if (el.type === "button") {
          checkTextType(el.text, `${ePath}.text`);
          if (el.text?.type !== "plain_text") {
            at(`${ePath}.text`, "button-text", "button text must be plain_text");
          }
          checkText(el.text, `${ePath}.text`, "button-text", 75);
          if (typeof el.value === "string" && el.value.length > 2000) {
            at(`${ePath}.value`, "button-value", `value is ${el.value.length} chars (limit 2000)`);
          }
        }
      });
    }
  });

  return findings;
}
