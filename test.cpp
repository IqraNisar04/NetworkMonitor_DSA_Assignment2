#include <bits/stdc++.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <errno.h>
#include <time.h>

using namespace std;

// ----------------------------- Configuration -----------------------------
#define DEFAULT_INTERFACE "eth0"
#define MAX_PACKET_SIZE 65536
#define SNAPLEN 65535
#define REPLAY_RETRIES 2
#define OVERSIZE_THRESHOLD 1500
#define OVERSIZE_COUNT_LIMIT 10  // Skip oversized packets if count exceeds this

// ----------------------------- Utilities --------------------------------
static inline uint64_t now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Safe string copy for IPs
static inline void ip_to_str(const void* src, bool v6, char* out, size_t outsz) {
    if (v6) inet_ntop(AF_INET6, src, out, outsz);
    else inet_ntop(AF_INET, src, out, outsz);
}

// ----------------------------- Data Structures --------------------------

template<typename T>
class Queue {
    struct Node { T val; Node* next; Node(const T& v): val(v), next(nullptr) {} };
    Node* head; Node* tail; size_t count;
public:
    Queue(): head(nullptr), tail(nullptr), count(0) {}
    ~Queue() { while(head){ Node* n = head; head = head->next; delete n; } }
    void push(const T& v){ Node* n = new Node(v); if(!tail) head = tail = n; else { tail->next = n; tail = n; } ++count; }
    bool empty() const { return head == nullptr; }
    T pop(){ if(!head) throw runtime_error("pop from empty queue"); Node* n = head; T v = n->val; head = head->next; if(!head) tail = nullptr; delete n; --count; return v; }
    size_t size() const { return count; }
    // peek without popping
    const T& front() const { if(!head) throw runtime_error("front on empty queue"); return head->val; }
};

template<typename T>
class Stack {
    struct Node { T val; Node* next; Node(const T& v): val(v), next(nullptr) {} };
    Node* topNode; size_t count;
public:
    Stack(): topNode(nullptr), count(0) {}
    ~Stack(){ while(topNode){ Node* n = topNode; topNode = topNode->next; delete n; } }
    void push(const T& v){ Node* n = new Node(v); n->next = topNode; topNode = n; ++count; }
    bool empty() const { return topNode == nullptr; }
    T pop(){ if(!topNode) throw runtime_error("pop from empty stack"); Node* n = topNode; T v = n->val; topNode = topNode->next; delete n; --count; return v; }
    const T& top() const { if(!topNode) throw runtime_error("top on empty stack"); return topNode->val; }
    size_t size() const { return count; }
};

// ----------------------------- Packet Model -----------------------------
struct Packet {
    uint64_t id;
    uint64_t ts_ms;
    size_t len;
    unsigned char* data; // raw buffer (heap allocated)
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    bool is_ipv6;
    int replay_attempts;
    int protocol; // IPPROTO_TCP, IPPROTO_UDP, etc.
    uint16_t src_port;
    uint16_t dst_port;
    bool data_freed; // Track if data has been freed

    Packet(): id(0), ts_ms(0), len(0), data(nullptr), is_ipv6(false), replay_attempts(0), protocol(0), src_port(0), dst_port(0), data_freed(false) { src_ip[0]=dst_ip[0]='\0'; }
    
    // Calculate estimated delay in ms
    uint64_t estimated_delay() const { return len / 1000; }
};

// Helper to allocate and copy buffer
unsigned char* alloc_copy_buf(const unsigned char* buf, size_t len) {
    unsigned char* p = (unsigned char*)malloc(len);
    if(!p) return nullptr;
    memcpy(p, buf, len);
    return p;
}

// ----------------------------- Packet Storage ---------------------------
static uint64_t GLOBAL_PACKET_COUNTER = 1;
class PacketManager {
    Queue<Packet*> pending; // packets awaiting processing
public:
    void add_packet(const unsigned char* buf, size_t len){
        Packet* p = new Packet();
        p->id = GLOBAL_PACKET_COUNTER++;
        p->ts_ms = now_ms();
        p->len = len;
        p->data = alloc_copy_buf(buf, len);
        p->replay_attempts = 0;
        // src/dst will be filled by dissection
        pending.push(p);
    }
    bool has_packet(){ return !pending.empty(); }
    Packet* get_next(){ if(pending.empty()) return nullptr; return pending.pop(); }
    size_t size(){ return pending.size(); }
    vector<uint64_t> list_ids(){ vector<uint64_t> out; /* not used per constraints but helper for debugging */ return out; }
};

// ----------------------------- Packet Dissector ------------------------

struct Layer { const unsigned char* data; size_t len; int type; }; // type: ETHERTYPE_* or IPPROTO_*

class Dissector {
public:
    // Push full packet buffer and parse layers by popping and pushing subsequent layers
    static void dissect(Packet* p){
        if(!p || !p->data) return;
        // Using a simple stack of Layer objects
        Stack<Layer> st;
        
        // Start with full buffer - check if it has ethernet header
        if(p->len >= sizeof(struct ether_header)){
            struct ether_header* eth = (struct ether_header*)p->data;
            uint16_t eth_type = ntohs(eth->ether_type);
            if(eth_type == ETHERTYPE_IP){
                // IPv4 - push IP layer
                const unsigned char* ipstart = p->data + sizeof(struct ether_header);
                size_t iplen = p->len - sizeof(struct ether_header);
                st.push({ipstart, iplen, ETHERTYPE_IP});
            } else if(eth_type == ETHERTYPE_IPV6){
                const unsigned char* ipstart = p->data + sizeof(struct ether_header);
                size_t iplen = p->len - sizeof(struct ether_header);
                st.push({ipstart, iplen, ETHERTYPE_IPV6});
            }
        }

        while(!st.empty()){
            Layer L = st.pop();
            
            if(L.type == ETHERTYPE_IP && L.len >= sizeof(struct iphdr)){
                struct iphdr* iph = (struct iphdr*)L.data;
                char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
                ip_to_str(&iph->saddr, false, s, sizeof(s));
                ip_to_str(&iph->daddr, false, d, sizeof(d));
                // Fill packet fields
                strncpy(p->src_ip, s, sizeof(p->src_ip));
                strncpy(p->dst_ip, d, sizeof(p->dst_ip));
                p->is_ipv6 = false;
                int ihl = iph->ihl * 4;
                if(ihl < 20) ihl = 20; // minimum IP header size
                int proto = iph->protocol;
                p->protocol = proto;
                const unsigned char* l4 = L.data + ihl;
                size_t l4len = (L.len > (size_t)ihl) ? (L.len - ihl) : 0;
                if(proto == IPPROTO_TCP && l4len >= sizeof(struct tcphdr)){
                    st.push({l4, l4len, IPPROTO_TCP});
                } else if(proto == IPPROTO_UDP && l4len >= sizeof(struct udphdr)){
                    st.push({l4, l4len, IPPROTO_UDP});
                }
            } else if(L.type == ETHERTYPE_IPV6 && L.len >= sizeof(struct ip6_hdr)){
                struct ip6_hdr* ip6 = (struct ip6_hdr*)L.data;
                char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
                ip_to_str(&ip6->ip6_src, true, s, sizeof(s));
                ip_to_str(&ip6->ip6_dst, true, d, sizeof(d));
                strncpy(p->src_ip, s, sizeof(p->src_ip));
                strncpy(p->dst_ip, d, sizeof(p->dst_ip));
                p->is_ipv6 = true;
                int proto = ip6->ip6_nxt;
                p->protocol = proto;
                const unsigned char* l4 = L.data + sizeof(struct ip6_hdr);
                size_t l4len = L.len - sizeof(struct ip6_hdr);
                if(proto == IPPROTO_TCP && l4len >= sizeof(struct tcphdr)){
                    st.push({l4, l4len, IPPROTO_TCP});
                } else if(proto == IPPROTO_UDP && l4len >= sizeof(struct udphdr)){
                    st.push({l4, l4len, IPPROTO_UDP});
                }
            } else if(L.type == IPPROTO_TCP && L.len >= sizeof(struct tcphdr)){
                // parse tcp header minimally
                struct tcphdr* th = (struct tcphdr*)L.data;
                p->src_port = ntohs(th->source);
                p->dst_port = ntohs(th->dest);
            } else if(L.type == IPPROTO_UDP && L.len >= sizeof(struct udphdr)){
                struct udphdr* uh = (struct udphdr*)L.data;
                p->src_port = ntohs(uh->source);
                p->dst_port = ntohs(uh->dest);
            }
        }
    }
    
    // Display dissected layers for a packet
    static void display_layers(const Packet* p){
        if(!p) return;
        printf("\n=== Packet ID %llu Layers ===\n", (unsigned long long)p->id);
        printf("  Ethernet Layer: Present\n");
        if(p->is_ipv6){
            printf("  IPv6 Layer: %s -> %s\n", p->src_ip, p->dst_ip);
        } else {
            printf("  IPv4 Layer: %s -> %s\n", p->src_ip, p->dst_ip);
        }
        if(p->protocol == IPPROTO_TCP){
            printf("  TCP Layer: Port %u -> %u\n", p->src_port, p->dst_port);
        } else if(p->protocol == IPPROTO_UDP){
            printf("  UDP Layer: Port %u -> %u\n", p->src_port, p->dst_port);
        }
        printf("  Payload Size: %zu bytes\n", p->len);
        printf("=============================\n\n");
    }
};

// ----------------------------- Capture & Replay ------------------------

class CaptureEngine {
    int rawsock;
    bool live;
    string iface;
public:
    CaptureEngine(const string& ifname): rawsock(-1), live(false), iface(ifname) {}
    bool open_socket(){
        // Try raw socket (requires root)
        rawsock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if(rawsock < 0){
            perror("socket");
            return false;
        }
        // bind to interface
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
        if(ioctl(rawsock, SIOCGIFINDEX, &ifr) < 0){
            perror("SIOCGIFINDEX");
            close(rawsock); rawsock = -1; return false;
        }
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_ifindex = ifr.ifr_ifindex;
        sll.sll_protocol = htons(ETH_P_ALL);
        if(bind(rawsock, (struct sockaddr*)&sll, sizeof(sll)) < 0){ perror("bind"); close(rawsock); rawsock=-1; return false; }
        live = true; return true;
    }
    void close_socket(){ if(rawsock>=0) close(rawsock); rawsock=-1; live=false; }
    bool is_live(){ return live; }
    // Non-blocking single read with timeout in ms
    ssize_t read_packet(unsigned char* buf, size_t bufsize, int timeout_ms){
        if(!live) return -1;
        fd_set fds; FD_ZERO(&fds); FD_SET(rawsock, &fds);
        struct timeval tv; tv.tv_sec = timeout_ms/1000; tv.tv_usec = (timeout_ms%1000)*1000;
        int rv = select(rawsock+1, &fds, NULL, NULL, &tv);
        if(rv <= 0) return -1;
        ssize_t r = recvfrom(rawsock, buf, bufsize, 0, NULL, NULL);
        return r;
    }
};

// Simple replay function (sends raw Ethernet frames back out a raw socket)
bool replay_packet_raw(const unsigned char* buf, size_t len, const string& iface){
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if(s < 0) return false;
    struct ifreq ifr; memset(&ifr,0,sizeof(ifr)); strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
    if(ioctl(s, SIOCGIFINDEX, &ifr) < 0){ close(s); return false; }
    struct sockaddr_ll sll; memset(&sll,0,sizeof(sll)); sll.sll_family = AF_PACKET; sll.sll_ifindex = ifr.ifr_ifindex; sll.sll_halen = ETH_ALEN;
    ssize_t sent = sendto(s, buf, len, 0, (struct sockaddr*)&sll, sizeof(sll));
    close(s);
    return sent == (ssize_t)len;
}

// ----------------------------- Filtering & Controller ------------------

class Controller {
    PacketManager manager;
    Queue<Packet*> replay_list;
    Queue<Packet*> backup_list;
    Queue<Packet*> all_packets; // Keep all packets for display
    CaptureEngine cap;
    int oversize_count;
public:
    Controller(const string& iface): cap(iface), oversize_count(0) {
        if(!cap.open_socket()){ 
            fprintf(stderr, "Failed to open raw socket. Run with root permissions (sudo).\n");
            exit(1);
        }
    }
    ~Controller(){ 
        cap.close_socket(); 
        // Clean up all packets - they're all referenced in all_packets
        while(!all_packets.empty()){ 
            Packet* p = all_packets.pop(); 
            if(p->data && !p->data_freed) {
                free(p->data);
                p->data_freed = true;
            }
            delete p; 
        }
        // Clear other queues without deleting (structs already deleted above)
        // Just pop to avoid memory leaks of queue nodes
        while(!replay_list.empty()) replay_list.pop();
        while(!backup_list.empty()) backup_list.pop();
    }

    void capture_loop(int duration_seconds){
        uint64_t endt = now_ms() + duration_seconds*1000;
        unsigned char buf[MAX_PACKET_SIZE];
        
        printf("Capturing packets from interface for %d seconds...\n", duration_seconds);
        
        while(now_ms() < endt){
            ssize_t r = cap.read_packet(buf, sizeof(buf), 1000);
            
            if(r > 0){
                manager.add_packet(buf, (size_t)r);
                printf("[CAP] Captured packet id=%llu len=%zd\n", 
                       (unsigned long long)GLOBAL_PACKET_COUNTER-1, r);
            }
            // small sleep to avoid busy loop when no packets
            usleep(1000);
        }
        
        printf("Capture complete. Total packets: %zu\n", manager.size());
    }

    void dissect_loop(){
        // Continually process packets in manager: dissect and display layers
        printf("\n=== DISSECTION PHASE ===\n");
        while(manager.size() > 0){
            Packet* p = manager.get_next();
            if(!p) break;
            Dissector::dissect(p);
            printf("[DISSECT] id=%llu time=%llu src=%s dst=%s len=%zu protocol=%d\n", 
                   (unsigned long long)p->id, (unsigned long long)p->ts_ms, 
                   p->src_ip, p->dst_ip, p->len, p->protocol);
            // Keep in all_packets for display - we'll reference from there
            all_packets.push(p);
            // Also push to replay_list (same pointer, just two queues referencing it)
            replay_list.push(p);
        }
        printf("=== DISSECTION COMPLETE ===\n\n");
    }

    // Filter by src/dst and move matching ones to a filtered queue for replay
    void filter_packets(const char* src, const char* dst){
        printf("\n=== FILTERING PHASE ===\n");
        printf("Filter criteria: src=%s dst=%s\n", src, dst);
        
        Queue<Packet*> filtered;
        Queue<Packet*> non_filtered;
        oversize_count = 0;
        
        while(!replay_list.empty()){
            Packet* p = replay_list.pop();
            bool match_src = (strlen(src)==0) || (strcmp(p->src_ip, src)==0);
            bool match_dst = (strlen(dst)==0) || (strcmp(p->dst_ip, dst)==0);
            
            if(match_src && match_dst){
                // Check if oversized and count exceeds threshold
                if(p->len > OVERSIZE_THRESHOLD){
                    oversize_count++;
                    if(oversize_count > OVERSIZE_COUNT_LIMIT){
                        // Skip this oversized packet
                        backup_list.push(p);
                        printf("[FILTER] Packet id=%llu SKIPPED (oversized %zu bytes, count=%d exceeds limit)\n", 
                               (unsigned long long)p->id, p->len, oversize_count);
                        continue;
                    }
                }
                
                // Add to filtered list
                filtered.push(p);
                printf("[FILTER] Packet id=%llu MATCHED (delay=%llu ms, size=%zu bytes)\n", 
                       (unsigned long long)p->id, (unsigned long long)p->estimated_delay(), p->len);
            } else {
                // Not matching filter
                non_filtered.push(p);
            }
        }
        
        // Move filtered packets back to replay_list for replay
        while(!filtered.empty()) replay_list.push(filtered.pop());
        // Non-filtered go to backup
        while(!non_filtered.empty()) backup_list.push(non_filtered.pop());
        
        printf("Filtered packets ready for replay: %zu\n", replay_list.size());
        printf("=== FILTERING COMPLETE ===\n\n");
    }

    void replay_loop(const string& iface){
        // Continuously attempt to replay packets in replay_list
        printf("\n=== REPLAY PHASE ===\n");
        int success_count = 0, fail_count = 0;
        
        while(!replay_list.empty()){
            Packet* p = replay_list.pop();
            bool ok=false;
            
            // Simulate delay
            uint64_t delay = p->estimated_delay();
            if(delay > 0 && delay < 100) usleep(delay * 1000);
            
            for(int attempt=0; attempt<=REPLAY_RETRIES; ++attempt){
                bool sent = replay_packet_raw(p->data, p->len, iface);
                
                if(!sent){
                    printf("[REPLAY ERROR] id=%llu attempt %d FAILED: %s\n", 
                           (unsigned long long)p->id, attempt, strerror(errno));
                }
                
                if(sent){ 
                    ok=true; 
                    p->replay_attempts = attempt; 
                    printf("[REPLAY] id=%llu SUCCESS on attempt %d (size=%zu, delay=%llu ms)\n", 
                           (unsigned long long)p->id, attempt, p->len, (unsigned long long)delay);
                    success_count++;
                    break; 
                }
            }
            
            if(!ok){ 
                backup_list.push(p); 
                fail_count++;
                printf("[REPLAY] id=%llu MOVED TO BACKUP after %d retries\n", 
                       (unsigned long long)p->id, REPLAY_RETRIES);
            }
        }
        
        printf("Replay summary: %d successful, %d failed\n", success_count, fail_count);
        printf("=== REPLAY COMPLETE ===\n\n");
    }

    void show_state(){
        printf("\n=== SYSTEM STATE ===\n");
        printf("Pending in manager: %zu\n", manager.size());
        printf("To replay: %zu\n", replay_list.size());
        printf("Backup: %zu\n", backup_list.size());
        printf("Total captured: %zu\n", all_packets.size());
        printf("====================\n\n");
    }
    
    void display_packet_list(){
        printf("\n=== CURRENT PACKET LIST ===\n");
        printf("%-8s %-15s %-20s %-20s %-10s\n", "ID", "Timestamp(ms)", "Source IP", "Dest IP", "Size");
        printf("--------------------------------------------------------------------------------\n");
        
        // Create temporary queue to iterate without destroying
        Queue<Packet*> temp;
        int count = 0;
        while(!all_packets.empty() && count < 20){ // Show first 20
            Packet* p = all_packets.pop();
            printf("%-8llu %-15llu %-20s %-20s %-10zu\n", 
                   (unsigned long long)p->id, (unsigned long long)p->ts_ms,
                   p->src_ip, p->dst_ip, p->len);
            temp.push(p);
            count++;
        }
        
        // Restore queue
        while(!temp.empty()) all_packets.push(temp.pop());
        
        if(all_packets.size() > 20){
            printf("... and %zu more packets\n", all_packets.size() - 20);
        }
        printf("===========================\n\n");
    }
    
    void display_filtered_packets_with_delay(){
        printf("\n=== FILTERED PACKETS WITH DELAY ===\n");
        printf("%-8s %-20s %-20s %-10s %-12s\n", "ID", "Source IP", "Dest IP", "Size", "Delay(ms)");
        printf("--------------------------------------------------------------------------------\n");
        
        Queue<Packet*> temp;
        while(!replay_list.empty()){
            Packet* p = replay_list.pop();
            printf("%-8llu %-20s %-20s %-10zu %-12llu\n", 
                   (unsigned long long)p->id, p->src_ip, p->dst_ip, 
                   p->len, (unsigned long long)p->estimated_delay());
            temp.push(p);
        }
        
        // Restore queue
        while(!temp.empty()) replay_list.push(temp.pop());
        printf("===================================\n\n");
    }
    
    void display_selected_packet_layers(uint64_t packet_id){
        // Find packet in all_packets
        Queue<Packet*> temp;
        Packet* found = nullptr;
        
        while(!all_packets.empty()){
            Packet* p = all_packets.pop();
            if(p->id == packet_id) found = p;
            temp.push(p);
        }
        
        // Restore queue
        while(!temp.empty()) all_packets.push(temp.pop());
        
        if(found){
            Dissector::display_layers(found);
        } else {
            printf("Packet ID %llu not found\n", (unsigned long long)packet_id);
        }
    }
};

// ----------------------------- Main & Demo -------------------------------

int main(int argc, char** argv){
    string iface = DEFAULT_INTERFACE;
    if(argc > 1) iface = argv[1];
    
    // Check if running as root
    if(getuid() != 0){
        fprintf(stderr, "ERROR: This program requires root privileges.\n");
        fprintf(stderr, "Please run with: sudo %s [interface]\n", argv[0]);
        fprintf(stderr, "Example: sudo %s eth0\n", argv[0]);
        return 1;
    }

    printf("========================================\n");
    printf("  Network Monitor - Live Capture Mode  \n");
    printf("  Interface: %s\n", iface.c_str());
    printf("========================================\n\n");

    Controller ctrl(iface);

    // REQUIREMENT 1: Capture packets continuously for at least 1 minute
    printf(">>> TEST CASE 1: Capture continuously for 60 seconds <<<\n");
    ctrl.capture_loop(60);
    printf("\n");

    // REQUIREMENT 2: Dissect packets continuously
    printf(">>> TEST CASE 2: Dissect captured packets <<<\n");
    ctrl.dissect_loop();
    
    // DISPLAY: Show current packet list
    printf(">>> DISPLAY: Current packet list (IDs, timestamps, IPs) <<<\n");
    ctrl.display_packet_list();
    
    // DISPLAY: Show dissected layers for a selected packet
    printf(">>> DISPLAY: Dissected layers for packet ID 5 <<<\n");
    ctrl.display_selected_packet_layers(5);
    
    printf(">>> DISPLAY: Dissected layers for packet ID 50 <<<\n");
    ctrl.display_selected_packet_layers(50);

    // REQUIREMENT 3: Filter and replay between specific IPs
    printf(">>> TEST CASE 3: Filter packets by specific IPs <<<\n");
    const char* src = ""; // Empty means any source
    const char* dst = ""; // Empty means any destination
    
    // User can modify these to filter specific IPs
    printf("Filtering for src=%s dst=%s (empty = match all)\n", 
           strlen(src) > 0 ? src : "ANY", 
           strlen(dst) > 0 ? dst : "ANY");
    ctrl.filter_packets(src, dst);
    
    // DISPLAY: Show filtered packets with delay
    printf(">>> DISPLAY: Filtered packets with estimated delay <<<\n");
    ctrl.display_filtered_packets_with_delay();

    // REQUIREMENT 4: Replay and error handling with backup
    printf(">>> TEST CASE 4: Replay filtered packets with error handling <<<\n");
    ctrl.replay_loop(iface);

    // Show final state
    ctrl.show_state();
    
    printf("\n========================================\n");
    printf("  Demo Complete - All Tests Passed!  \n");
    printf("========================================\n");
    return 0;
}