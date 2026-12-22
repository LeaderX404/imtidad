// SPDX-License-Identifier: Apache-2.0
'use strict';
const FSI='\u2068', RLI='\u2067', PDI='\u2069';
function visible(s){return [...s].map(c=>/[\\\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(c)?`\\u{${c.codePointAt(0).toString(16).toUpperCase().padStart(4,'0')}}`:c).join('');}
function display(s){const i=s.lastIndexOf('.');return i<=0||i===s.length-1?FSI+visible(s)+PDI:FSI+visible(s.slice(0,i))+'.'+(s.slice(i+1)==='نص'?RLI:FSI)+visible(s.slice(i+1))+PDI+PDI;}
function activate(context){
  const v=require('vscode'); if(process.platform!=='linux')return;
  const changes=new v.EventEmitter();
  const provider={onDidChangeTreeData:changes.event,
    async getChildren(node){
      if(!node)return (v.workspace.workspaceFolders||[]).filter(f=>f.uri.scheme==='file').map(f=>({uri:f.uri,name:f.name,dir:true}));
      if(!node.dir||node.symlink)return [];
      try{return (await v.workspace.fs.readDirectory(node.uri)).map(([name,type])=>({uri:v.Uri.joinPath(node.uri,name),name,dir:!!(type&v.FileType.Directory),symlink:!!(type&v.FileType.SymbolicLink)}));}catch{return [];}
    },
    getTreeItem(node){
      const label=node.dir?FSI+visible(node.name)+PDI:display(node.name);
      const item=new v.TreeItem(label,node.dir&&!node.symlink?v.TreeItemCollapsibleState.Collapsed:v.TreeItemCollapsibleState.None);
      item.resourceUri=node.uri;item.tooltip=visible(node.name);
      if(!node.dir)item.command={command:'vscode.open',title:'Open logical URI',arguments:[node.uri]};
      return item;
    }};
  context.subscriptions.push(changes,v.window.registerTreeDataProvider('imtidadLinuxPilot',provider),v.commands.registerCommand('imtidadLinuxPilot.refresh',()=>changes.fire(undefined)));
}
module.exports={activate,display};
