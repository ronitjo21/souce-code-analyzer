import React from "react";
import Icon from "./icons";

export default function RepositoryVisual({project,stageIndex}) {
  const indexing=Number.isFinite(stageIndex);
  const nodes=[
    {icon:Icon.Repo,title:project?.name || "Repository source",detail:project?.files > 0 ? `${project.files} source files discovered` : "Files, modules, and implementation",start:0,end:2},
    {icon:Icon.Shield,title:"Scanner evidence",detail:"Code patterns and reviewable locations",start:2,end:4},
    {icon:Icon.Code,title:"Searchable code context",detail:project?.chunks > 0 ? `${project.chunks} code sections` : "Relevant source for your next question",start:4,end:6},
  ];
  return <div className="code-scene repository-visual" aria-label="Repository analysis workflow"><div className="repo-visual-top"><span className="window-controls"><i/><i/><i/></span><span>SOURCE / EVIDENCE / ANSWERS</span><Icon.Code/></div><div className="repo-visual-nodes">{nodes.map(({icon:NodeIcon,title,detail,start,end},index)=>{const active=indexing && stageIndex>=start && stageIndex<end;const done=indexing && stageIndex>=end;return <React.Fragment key={title}><div className={`repo-visual-node ${active ? "is-active" : ""} ${done ? "is-done" : ""}`}><span className="repo-node-icon"><NodeIcon/></span><div><strong>{title}</strong><span>{detail}</span></div>{done ? <span className="repo-node-check">✓</span> : active ? <span className="tiny-spinner"/> : null}</div>{index<2 && <span className={`repo-visual-connector ${active || done ? "flowing" : ""}`} aria-hidden="true"/>}</React.Fragment>;})}</div><div className="repo-visual-footer"><Icon.File/><span>{indexing ? "Live repository setup" : "Source-grounded code intelligence"}</span></div></div>;
}
