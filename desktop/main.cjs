const {app,BrowserWindow,ipcMain,Menu,dialog,Tray,nativeImage,Notification,shell}=require('electron');
const fs=require('node:fs');const path=require('node:path');const {randomBytes}=require('node:crypto');const {pathToFileURL}=require('node:url');
let win,tray,server,quitting=false;const token=randomBytes(32).toString('hex');
if(!app.requestSingleInstanceLock())app.quit();else{
app.on('second-instance',()=>{win?.show();win?.focus()});
app.whenReady().then(async()=>{
 const dir=app.getPath('userData');fs.mkdirSync(dir,{recursive:true});
 const config=path.join(dir,'config.local.json');
 const legacy=path.join(app.getPath('home'),'infra-monitor','config.local.json');
 if(!fs.existsSync(config)&&fs.existsSync(legacy))fs.copyFileSync(legacy,config,fs.constants.COPYFILE_EXCL);
 process.env.INFRA_TOKEN=token;process.env.INFRA_DESKTOP='1';process.env.INFRA_DIR=dir;process.env.INFRA_PORT='0';
 const mod=await import(pathToFileURL(path.join(__dirname,'..','server.mjs')).href);server=mod.server;
 if(!server.listening)await new Promise((resolve,reject)=>{server.once('listening',resolve);server.once('error',reject)});
 const origin='http://127.0.0.1:'+server.address().port;
 const boundsFile=path.join(dir,'window.json');let saved={};try{saved=JSON.parse(fs.readFileSync(boundsFile,'utf8'))}catch{}
 win=new BrowserWindow({width:340,height:310,minWidth:300,minHeight:260,x:Number.isInteger(saved.x)?saved.x:undefined,y:Number.isInteger(saved.y)?saved.y:undefined,frame:false,alwaysOnTop:true,backgroundColor:'#0b1019',webPreferences:{preload:path.join(__dirname,'preload.cjs'),contextIsolation:true,sandbox:true,nodeIntegration:false}});
 win.webContents.setWindowOpenHandler(()=>({action:'deny'}));win.webContents.on('will-navigate',(e,url)=>{if(url!==origin+'/')e.preventDefault()});
 const trusted=e=>e.sender===win.webContents&&e.senderFrame?.url===origin+'/';
 ipcMain.handle('auth',e=>trusted(e)?token:null);
 ipcMain.handle('expand',(e,v)=>{if(trusted(e)&&typeof v==='boolean')win.setSize(v?900:340,v?720:310)});
 ipcMain.handle('control',(e,v)=>{if(!trusted(e))return;if(v==='hide')win.hide();if(v==='pin')win.setAlwaysOnTop(!win.isAlwaysOnTop());if(v==='opacity')win.setOpacity(win.getOpacity()===1?.85:1);if(v==='quit')app.quit();if(v==='startup'&&app.isPackaged)app.setLoginItemSettings({openAtLogin:!app.getLoginItemSettings().openAtLogin});});
 ipcMain.handle('web',async e=>{if(!trusted(e))return;await shell.openExternal(origin+'/#view='+mod.webToken);return mod.remoteServer?.listening?'https://'+process.env.INFRA_WEB_BIND+':8443/#view='+mod.webToken:null});
 ipcMain.handle('notify',(e,v)=>{if(trusted(e)&&typeof v==='string'&&v.length<=200&&Notification.isSupported())new Notification({title:'Infra Monitor',body:v}).show()});
 const pixels=Buffer.alloc(16*16*4);for(let y=0;y<16;y++)for(let x=0;x<16;x++){const i=(y*16+x)*4;pixels[i]=220;pixels[i+1]=160;pixels[i+2]=45;pixels[i+3]=(x>1&&x<14&&y>1&&y<14)?255:0}const icon=nativeImage.createFromBitmap(pixels,{width:16,height:16});
 tray=new Tray(icon);tray.setToolTip('Infra Monitor');tray.setContextMenu(Menu.buildFromTemplate([{label:'Abrir',click:()=>win.show()},{label:'Sair',click:()=>app.quit()}]));tray.on('double-click',()=>win.show());
 win.on('close',e=>{try{fs.writeFileSync(boundsFile,JSON.stringify(win.getBounds()))}catch{}if(!quitting){e.preventDefault();win.hide()}});
 await win.loadURL(origin+'/');
 }).catch(e=>{dialog.showErrorBox('Infra Monitor',String(e.message));app.quit()});
 app.on('before-quit',()=>{quitting=true;server?.close()});
}
