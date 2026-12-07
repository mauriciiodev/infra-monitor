const {app,BrowserWindow,ipcMain,Menu}=require('electron');
const fs=require('node:fs');const path=require('node:path');let win;
app.whenReady().then(()=>{const file=path.join(app.getPath('userData'),'window.json');let saved={};try{saved=JSON.parse(fs.readFileSync(file,'utf8'))}catch{}
win=new BrowserWindow({width:340,height:420,x:Number.isInteger(saved.x)?saved.x:undefined,y:Number.isInteger(saved.y)?saved.y:undefined,alwaysOnTop:true,webPreferences:{preload:path.join(__dirname,'preload.cjs'),contextIsolation:true,sandbox:true,nodeIntegration:false}});
win.webContents.setWindowOpenHandler(()=>({action:'deny'}));win.webContents.on('will-navigate',(e,url)=>{if(url!=='http://127.0.0.1:8787/')e.preventDefault()});
win.loadURL('http://127.0.0.1:8787/');win.on('close',()=>{try{fs.writeFileSync(file,JSON.stringify(win.getBounds()))}catch{}});
ipcMain.handle('expand',(event,expanded)=>{if(event.sender!==win.webContents||typeof expanded!=='boolean')return;win.setSize(expanded?850:340,expanded?700:420)});
Menu.setApplicationMenu(Menu.buildFromTemplate([{label:'Monitor',submenu:[{label:'Sempre no topo',type:'checkbox',checked:true,click:i=>win.setAlwaysOnTop(i.checked)},{label:'Transparência 85%',click:()=>win.setOpacity(.85)},{label:'Opacidade 100%',click:()=>win.setOpacity(1)},{label:'Iniciar com Windows',type:'checkbox',checked:app.getLoginItemSettings().openAtLogin,click:i=>app.setLoginItemSettings({openAtLogin:i.checked})},{role:'quit'}]}]));
});app.on('window-all-closed',()=>app.quit());
