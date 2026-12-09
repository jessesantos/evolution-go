package whatsmeow_service

import (
	"sync"

	"go.mau.fi/whatsmeow"
)

// ClientMapsMu protege killChannel, clientPointer e myClientPointer,
// compartilhados por referência entre os serviços e os handlers de eventos.
// Toda leitura usa RLock; atribuições e exclusões usam Lock.
// Copie a referência e libere o lock antes de I/O, envio em canais ou chamadas
// de ciclo de vida. O lock protege os mapas, não os objetos neles armazenados.
var ClientMapsMu sync.RWMutex

type ClientGenerationSnapshot struct {
	Client      *whatsmeow.Client
	MyClient    *MyClient
	KillChannel chan bool
}

func SnapshotClientGeneration(id string, channels map[string]chan bool, clients map[string]*whatsmeow.Client, handlers map[string]*MyClient) ClientGenerationSnapshot {
	ClientMapsMu.RLock()
	defer ClientMapsMu.RUnlock()
	return ClientGenerationSnapshot{clients[id], handlers[id], channels[id]}
}

// Um canal identifica uma geração; nunca é fechado porque produtores podem
// manter snapshots válidos depois da remoção dos mapas.
func SignalClientStop(kill chan bool) {
	select {
	case kill <- true:
	default:
	}
}

func CreateClientGeneration(id string, channels map[string]chan bool) (chan bool, bool) {
	ClientMapsMu.Lock()
	defer ClientMapsMu.Unlock()
	if current := channels[id]; current != nil {
		return current, false
	}
	kill := make(chan bool, 1)
	channels[id] = kill
	return kill, true
}

func DeleteClientGeneration(id string, kill chan bool, channels map[string]chan bool, clients map[string]*whatsmeow.Client, handlers map[string]*MyClient) bool {
	ClientMapsMu.Lock()
	defer ClientMapsMu.Unlock()
	if channels[id] != kill {
		return false
	}
	delete(channels, id)
	delete(clients, id)
	delete(handlers, id)
	return true
}

func (w *whatsmeowService) waitForClientStop(id string, client *whatsmeow.Client, kill chan bool) bool {
	<-kill
	client.Disconnect()
	return DeleteClientGeneration(id, kill, w.killChannel, w.clientPointer, w.myClientPointer)
}
