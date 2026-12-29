'use strict'
const fs=require('node:fs'),base='node_modules/@vladmandic/face-api/'
fs.mkdirSync('dist/face',{recursive:true})
for(const model of ['tiny_face_detector_model','face_landmark_68_model','face_recognition_model']){
 for(const suffix of ['.bin','-weights_manifest.json']){
  const file=model+suffix
  fs.copyFileSync(base+'model/'+file,'dist/face/'+file)
 }
}
fs.copyFileSync(base+'dist/face-api.js','dist/face/face-api.js')
fs.copyFileSync(base+'LICENSE','dist/face/LICENSE.txt')
