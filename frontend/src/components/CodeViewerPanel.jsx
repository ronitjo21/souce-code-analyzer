import React, { useState } from "react";
import { Light as Highlighter } from "react-syntax-highlighter";
import javascript from "react-syntax-highlighter/dist/esm/languages/hljs/javascript";
import typescript from "react-syntax-highlighter/dist/esm/languages/hljs/typescript";
import python from "react-syntax-highlighter/dist/esm/languages/hljs/python";
import json from "react-syntax-highlighter/dist/esm/languages/hljs/json";
import css from "react-syntax-highlighter/dist/esm/languages/hljs/css";
import xml from "react-syntax-highlighter/dist/esm/languages/hljs/xml";
import bash from "react-syntax-highlighter/dist/esm/languages/hljs/bash";
import java from "react-syntax-highlighter/dist/esm/languages/hljs/java";
import go from "react-syntax-highlighter/dist/esm/languages/hljs/go";
import { Dialog } from "./LandingPage";
import Icon from "./icons";
for (const [name, language] of Object.entries({javascript,typescript,python,json,css,xml,bash,java,go})) Highlighter.registerLanguage(name,language);
const theme={hljs:{color:"#e5e5ef",background:"transparent"},"hljs-keyword":{color:"#ff9eb1"},"hljs-string":{color:"#b9d2a5"},"hljs-number":{color:"#d9b3e9"},"hljs-comment":{color:"#89899e",fontStyle:"italic"},"hljs-title":{color:"#f1d0a1"},"hljs-attr":{color:"#e7c4cf"}};
export default function CodeViewerPanel({fileData,onClose}) {
  const [showFull,setShowFull]=useState(false);
  const [copied,setCopied]=useState(false);
  const content=fileData.content || "";
  const lines=content.split("\n");
  const first=Math.max(1,Number(fileData.start_line) || 1);
  const last=Math.max(first,Number(fileData.end_line) || first);
  const start=showFull ? 0 : Math.max(0,first-61);
  const end=showFull ? lines.length : Math.min(lines.length,last+60);
  const copy=async()=>{try{await navigator.clipboard.writeText(content);setCopied(true);}catch{setCopied(false);}};
  return <Dialog title="Source file viewer" onClose={onClose} className="source-dialog"><header className="source-dialog-header"><div><span className="eyebrow">SOURCE EVIDENCE</span><h2><Icon.File/>{fileData.file_path}</h2><p>{fileData.language || "Source file"} · Lines {first}{last!==first ? `–${last}` : ""} · {lines.length.toLocaleString()} total lines</p></div><button className="button button-subtle" onClick={copy}>{copied ? "Copied" : "Copy file"}</button></header>{fileData.stale && <div className="notice warning">This source has changed since the finding was recorded. The highlighted location may be outdated; run a new scan.</div>}<div className="source-code-toolbar"><span>Showing lines {start+1}–{end}</span>{lines.length > end-start && <button className="text-button" onClick={()=>setShowFull(true)}>Show full file</button>}</div><div className="source-code-scroll"><Highlighter language={fileData.language || "text"} style={theme} showLineNumbers startingLineNumber={start+1} wrapLines customStyle={{margin:0,padding:"20px 18px",background:"transparent",fontSize:"13px",lineHeight:1.9,fontFamily:"'IBM Plex Mono',monospace"}} lineNumberStyle={{color:"#68687c",minWidth:"3em",paddingRight:"1.5em"}} lineProps={number=>({style:{display:"block",background:number>=first && number<=last ? "rgba(206,23,59,.17)":"transparent",borderLeft:number>=first && number<=last ? "2px solid #ef4567":"2px solid transparent",paddingLeft:"10px"}})}>{lines.slice(start,end).join("\n")}</Highlighter></div><footer className="source-dialog-footer"><span className="source-highlight-key"/> Highlighted lines correspond to the scanner’s recorded location.</footer></Dialog>;
}
