import {validatePeerRequest,nextPeerIp} from "./api/peer.mjs";
const form=document.getElementById("peerPlanner"),state=document.getElementById("peerResult");
form.addEventListener("submit",event=>{
 event.preventDefault();
 const name=form.elements.peerName.value;
 const publicKey=form.elements.peerKey.value;
 const used=form.elements.usedAddresses.value.trim().split(/[\s,]+/).filter(Boolean);
 const request=validatePeerRequest({name,publicKey});
 form.elements.peerKey.value="";
 if(!request.ok){state.textContent=request.reason==="bad_name"?"Enter a valid device name (letters, numbers, hyphens or underscores).":"Enter a canonical WireGuard public key from your device. Never enter a private key.";return;}
 const candidate=nextPeerIp(used);
 if(!candidate){state.textContent="No available candidate or invalid/duplicate reserved addresses. Check the list (10.96.0.2–10.96.0.254).";return;}
 state.textContent="Candidate for "+request.name+": "+candidate+"/32. Not reserved or provisioned; a live server must validate its own inventory and verified approval.";
});
