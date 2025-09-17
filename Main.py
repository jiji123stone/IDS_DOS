import scapy.all as scapy
import pandas as pd
import time
import numpy as np
from scapy.layers.inet import IP, TCP
import pickle
import requests

with open('RobustScaler.pkl', 'rb') as file:
    scaler = pickle.load(file)
with open('PCAA.pkl', 'rb') as file:
    pca = pickle.load(file)
with open('TreeDecision_model.pkl', 'rb') as file:
    model = pickle.load(file)

 
#print("Colonnes du DataFrame de prédiction :", df.columns)






# Fonction pour capturer les paquets entre 2 hôtes
def capture_packets(interface, timeout):
    packets = scapy.sniff(iface=interface, timeout=timeout  )  # Capturer pendant 30 secondes
    return packets
 

# Fonction pour calculer les statistiques du trafic
 
 
def calculate_traffic_features(packets):
        # Initialisation des variables pour les statistiques
    features = {}
    print(f"Nombre de paquets capturés : {len(packets)}")
   
   # fwd_packets = [
    #pkt for pkt in packets
    #if IP in pkt and TCP in pkt and pkt[IP].src == '10.0.2.15'
#]

    
    fwd_packets = [pkt for pkt in packets if IP in pkt and pkt[IP].src == '192.168.93.129']  # Source IP = hôte1
    bwd_packets = [pkt for pkt in packets if IP in pkt and pkt[IP].dst == '192.168.40.1']  # Destination IP = hôte1
    #print(fwd_packets[0])
    
    
    # Exemple d'extraction du port de destination du premier paquet
    if len(fwd_packets) > 0 and TCP in fwd_packets[0]:
        dest_port = fwd_packets[0][TCP].dport
        print(f"Destination Port: {dest_port}")
    else:
        print("Le paquet n'a pas de port de destination ou ce n'est pas un paquet TCP.")

    print(f"Nombre de paquets issue de SOURCE : {len(fwd_packets)} ")
    print(f"Nombre de paquets issue de DESTINATION : {len(bwd_packets)} ")
    
    nb_pcks=len(fwd_packets)
    
    
    first_fwd_time = fwd_packets[0].time
        
    
        # Dernier paquet du flux backward (bwd)
    last_bwd_time = bwd_packets[-1].time  # Utiliser le dernier paquet

        # Calculer la différence de temps entre le premier paquet du flux forward et le dernier du flux backward
    Flow_Duration = last_bwd_time - first_fwd_time
    
    total_fwd_packets = len(fwd_packets)
    total_bwd_packets = len(bwd_packets)

    print(f"Différence de temps entre les paquets : {Flow_Duration} secondes")
    
    first_packet = packets[0]
    
    #dst_port = first_packet.dport 
    
    #print("hhhhhh",dst_port)
    
    total_length_fwd = sum([len(pkt) for pkt in fwd_packets if IP in pkt])
    
    total_length_bwd = sum([len(pkt) for pkt in bwd_packets if IP in pkt])
 
 
       # Extraire les longueurs des paquets
    fwd_lengths = [len(pkt) for pkt in fwd_packets]
    bwd_lengths = [len(pkt) for pkt in bwd_packets]

# Calcul des statistiques avec NumPy
    if len(fwd_lengths)>0:
        fwd_max = np.max(fwd_lengths)
        fwd_min = np.min(fwd_lengths)
        fwd_mean = np.mean(fwd_lengths)
        fwd_std = np.std(fwd_lengths)
    else:
        fwd_max = fwd_min = fwd_mean = fwd_std = 0

    if len(bwd_lengths)>0:
        bwd_max = np.max(bwd_lengths)
        bwd_min = np.min(bwd_lengths)
        bwd_mean = np.mean(bwd_lengths)
        bwd_std = np.std(bwd_lengths)
    else:
        bwd_max = bwd_min = bwd_mean = bwd_std = 0
        
        
        
        
        
        
        
        
        
    flow_packets = fwd_packets + bwd_packets

    # Vérifier si des paquets sont présents
    if len(flow_packets) > 0:
        # Trier les paquets par horodatage
        flow_packets.sort(key=lambda pkt: pkt.time)

        # Calculer la durée totale du flux
        flow_duration = flow_packets[-1].time - flow_packets[0].time

        # Calculer Flow Bytes/s et Flow Packets/s
        total_bytes = sum(len(pkt) for pkt in flow_packets)
        flow_bytes_per_sec = total_bytes / flow_duration if flow_duration > 0 else 0
        flow_packets_per_sec = len(flow_packets) / flow_duration if flow_duration > 0 else 0

        # Calculer les IAT (Inter-Arrival Times)
        iat_values = [
            flow_packets[i + 1].time - flow_packets[i].time
            for i in range(len(flow_packets) - 1)
        ]

        # Calcul des statistiques IAT
        iat_mean = np.mean(iat_values) if iat_values else 0
        iat_std = np.std(iat_values) if iat_values else 0
        iat_max = np.max(iat_values) if iat_values else 0
        iat_min = np.min(iat_values) if iat_values else 0
    else:
        flow_duration = 0
        flow_bytes_per_sec = flow_packets_per_sec = 0
        iat_mean = iat_std = iat_max = iat_min = 0
        
        
        
        
        
    fwd_packets.sort(key=lambda pkt: pkt.time)
    bwd_packets.sort(key=lambda pkt: pkt.time)

    # Calcul des IAT pour les paquets forward
    if len(fwd_packets) > 0:
        fwd_iat_values = [fwd_packets[i + 1].time - fwd_packets[i].time for i in range(len(fwd_packets) - 1)]
        fwd_iat_total = sum(fwd_iat_values)
        fwd_iat_mean = np.mean(fwd_iat_values)
        fwd_iat_std = np.std(fwd_iat_values)
        fwd_iat_max = np.max(fwd_iat_values)
        fwd_iat_min = np.min(fwd_iat_values)
    else:
        fwd_iat_total = fwd_iat_mean = fwd_iat_std = fwd_iat_max = fwd_iat_min = 0

    # Calcul des IAT pour les paquets backward
    if len(bwd_packets) > 0:
        bwd_iat_values = [bwd_packets[i + 1].time - bwd_packets[i].time for i in range(len(bwd_packets) - 1)]
        bwd_iat_total = sum(bwd_iat_values)
        bwd_iat_mean = np.mean(bwd_iat_values)
        bwd_iat_std = np.std(bwd_iat_values)
        bwd_iat_max = np.max(bwd_iat_values)
        bwd_iat_min = np.min(bwd_iat_values)
    else:
        bwd_iat_total = bwd_iat_mean = bwd_iat_std = bwd_iat_max = bwd_iat_min = 0

     
    
    
    
    
    # Calcul des indicateurs
    fwd_psh_flags = sum(1 for pkt in fwd_packets if TCP in pkt and pkt[TCP].flags & 0x08)  # PSH flag
    bwd_psh_flags = sum(1 for pkt in bwd_packets if TCP in pkt and pkt[TCP].flags & 0x08)

    fwd_urg_flags = sum(1 for pkt in fwd_packets if TCP in pkt and pkt[TCP].flags & 0x20)  # URG flag
    bwd_urg_flags = sum(1 for pkt in bwd_packets if TCP in pkt and pkt[TCP].flags & 0x20)

    fwd_header_length = sum(len(pkt[IP]) - len(pkt[IP].payload) for pkt in fwd_packets if IP in pkt)
    bwd_header_length = sum(len(pkt[IP]) - len(pkt[IP].payload) for pkt in bwd_packets if IP in pkt)

    # Calcul des paquets par seconde (Fwd Packets/s et Bwd Packets/s)
    if len(fwd_packets) > 0:
        fwd_duration = fwd_packets[-1].time - fwd_packets[0].time
        fwd_packets_per_sec = len(fwd_packets) / fwd_duration if fwd_duration > 0 else 0
        print("fwd_packets_per_sec",fwd_packets_per_sec)
    else:
        fwd_packets_per_sec = 0

    if len(bwd_packets) > 0:
        bwd_duration = bwd_packets[-1].time - bwd_packets[0].time
        bwd_packets_per_sec = len(bwd_packets) / bwd_duration if bwd_duration > 0 else 0
    else:
        bwd_packets_per_sec = 0
        
        
        
        
        
        
        
        
    packet_lengths = [len(pkt) for pkt in packets if IP in pkt]

    # Calcul des métriques des longueurs de paquets
    if len(packet_lengths)>0:
        min_packet_length = np.min(packet_lengths)
        max_packet_length = np.max(packet_lengths)
        packet_length_mean = np.mean(packet_lengths)
        packet_length_std = np.std(packet_lengths)
        packet_length_variance = np.var(packet_lengths)
    else:
        min_packet_length = max_packet_length = packet_length_mean = packet_length_std = packet_length_variance = 0
        
        
        
        
        
        
        
        
        
    tcp_packets = [pkt for pkt in packets if IP in pkt and TCP in pkt]

    # Initialiser les compteurs de flags
    fin_flag_count = 0
    syn_flag_count = 0
    rst_flag_count = 0
    psh_flag_count = 0
    ack_flag_count = 0
    urg_flag_count = 0
    cwe_flag_count = 0
    ece_flag_count = 0

    # Longueur des paquets pour calculer la taille moyenne
    packet_sizes = []

    # Compter les flags et calculer la taille des paquets
    for pkt in tcp_packets:
        if TCP in pkt:
            packet_sizes.append(len(pkt))  # Ajouter la taille du paquet
            if pkt[TCP].flags & 0x01:  # FIN flag
                fin_flag_count += 1
            if pkt[TCP].flags & 0x02:  # SYN flag
                syn_flag_count += 1
            if pkt[TCP].flags & 0x04:  # RST flag
                rst_flag_count += 1
            if pkt[TCP].flags & 0x08:  # PSH flag
                psh_flag_count += 1
            if pkt[TCP].flags & 0x10:  # ACK flag
                ack_flag_count += 1
            if pkt[TCP].flags & 0x20:  # URG flag
                urg_flag_count += 1
            if pkt[TCP].flags & 0x40:  # CWE flag (Congestion Window Reduced)
                cwe_flag_count += 1
            if pkt[TCP].flags & 0x80:  # ECE flag (ECN Echo)
                ece_flag_count += 1

    # Calculer la taille moyenne des paquets
    average_packet_size = np.mean(packet_sizes) if packet_sizes else 0

    # Calculer Down/Up Ratio (assumption: Down = Destination IP, Up = Source IP)
    down_packets = [pkt for pkt in tcp_packets if pkt[IP].dst == '192.168.40.1']
    up_packets = [pkt for pkt in tcp_packets if pkt[IP].src == '192.168.93.129']

    down_up_ratio = len(down_packets) / len(up_packets) if len(up_packets) > 0 else 0
    
    print("down up ratio", down_up_ratio)
    
    
    
    
    
    
    ####################################"0"
    
    
     

    # Calcul de la taille moyenne des paquets (Average Packet Size)
    all_packets = fwd_packets + bwd_packets
    packet_sizes = [len(pkt) for pkt in all_packets if IP in pkt]
    average_packet_size = np.mean(packet_sizes) if packet_sizes else 0

    # Calcul de la taille moyenne des segments pour les paquets envoyés et reçus
    fwd_segment_sizes = [len(pkt) for pkt in fwd_packets if IP in pkt]
    bwd_segment_sizes = [len(pkt) for pkt in bwd_packets if IP in pkt]

    avg_fwd_segment_size = np.mean(fwd_segment_sizes) if fwd_segment_sizes else 0
    avg_bwd_segment_size = np.mean(bwd_segment_sizes) if bwd_segment_sizes else 0

    # Calcul de la longueur de l'en-tête pour les paquets envoyés (Fwd Header Length)
    fwd_header_lengths = [
        (pkt[IP].ihl * 4 + pkt[TCP].dataofs * 4) if TCP in pkt else pkt[IP].ihl * 4
        for pkt in fwd_packets
    ]
    fwd_header_length = np.mean(fwd_header_lengths) if fwd_header_lengths else 0

    # Calcul de Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate
    # Supposons que "bulk" ici signifie les paquets envoyés en une certaine période de temps
    # Vous pouvez calculer la taille totale des paquets envoyés et le nombre de paquets pour chaque bulk

    bulk_size_fwd = np.sum(fwd_segment_sizes) if fwd_segment_sizes else 0
    bulk_packets_fwd = len(fwd_segment_sizes)
    fwd_avg_bytes_bulk = bulk_size_fwd / bulk_packets_fwd if bulk_packets_fwd else 0
    fwd_avg_packets_bulk = bulk_packets_fwd  # le nombre total de paquets dans le "bulk"
    fwd_avg_bulk_rate = fwd_avg_bytes_bulk / (np.max([pkt.time for pkt in fwd_packets]) - np.min([pkt.time for pkt in fwd_packets])) if fwd_packets else 0

    # Calcul de Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate
    bulk_size_bwd = np.sum(bwd_segment_sizes) if bwd_segment_sizes else 0
    bulk_packets_bwd = len(bwd_segment_sizes)
    bwd_avg_bytes_bulk = bulk_size_bwd / bulk_packets_bwd if bulk_packets_bwd else 0
    bwd_avg_packets_bulk = bulk_packets_bwd  # le nombre total de paquets dans le "bulk"
    bwd_avg_bulk_rate = bwd_avg_bytes_bulk / (np.max([pkt.time for pkt in bwd_packets]) - np.min([pkt.time for pkt in bwd_packets])) if bwd_packets else 0

    # Affichage des résultats
    print(f"Average Packet Size: {average_packet_size}")
    print(f"Avg Fwd Segment Size: {avg_fwd_segment_size}")
    print(f"Avg Bwd Segment Size: {avg_bwd_segment_size}")
    print(f"Fwd Header Length: {fwd_header_length}")
    print(f"Fwd Avg Bytes/Bulk: {fwd_avg_bytes_bulk}")
    print(f"Fwd Avg Packets/Bulk: {fwd_avg_packets_bulk}")
    print(f"Fwd Avg Bulk Rate: {fwd_avg_bulk_rate}")
    print(f"Bwd Avg Bytes/Bulk: {bwd_avg_bytes_bulk}")
    print(f"Bwd Avg Packets/Bulk: {bwd_avg_packets_bulk}")
    print(f"Bwd Avg Bulk Rate: {bwd_avg_bulk_rate}")

    
     
    
    
    
    
    
    
    
    
    
    
    
    
        
        # Dictionnaires pour stocker les statistiques des subflows
    subflows_fwd_packets = {}
    subflows_fwd_bytes = {}
    subflows_bwd_packets = {}
    subflows_bwd_bytes = {}

    # Identifier les subflows par les couples (Source IP, Destination IP, Source Port, Destination Port)
    for pkt in fwd_packets:
        if TCP in pkt:
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)  # Couple (source, destination, port source, port destination)
            
            # Comptabiliser les paquets et les octets pour chaque subflow
            if key not in subflows_fwd_packets:
                subflows_fwd_packets[key] = 0
                subflows_fwd_bytes[key] = 0
            subflows_fwd_packets[key] += 1
            subflows_fwd_bytes[key] += len(pkt)

    for pkt in bwd_packets:
        if TCP in pkt:
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)  # Couple (source, destination, port source, port destination)
            
            # Comptabiliser les paquets et les octets pour chaque subflow
            if key not in subflows_bwd_packets:
                subflows_bwd_packets[key] = 0
                subflows_bwd_bytes[key] = 0
            subflows_bwd_packets[key] += 1
            subflows_bwd_bytes[key] += len(pkt)

    # Affichage des résultats pour les subflows
    """for key in subflows_fwd_packets:
        print(f"Subflow {key}:")
        print(f"  Fwd Packets: {subflows_fwd_packets[key]}")
        print(f"  Fwd Bytes: {subflows_fwd_bytes[key]}")
        print(f"  Bwd Packets: {subflows_bwd_packets.get(key, 0)}")
        print(f"  Bwd Bytes: {subflows_bwd_bytes.get(key, 0)}")
        print("-" * 40)"""
        
    # Affichage de la longueur de chaque dictionnaire
    print(f"Longueur de subflows_fwd_packets: {len(subflows_fwd_packets)}")
    print(f"Longueur de subflows_fwd_bytes: {len(subflows_fwd_bytes)}")
    print(f"Longueur de subflows_bwd_packets: {len(subflows_bwd_packets)}")
    print(f"Longueur de subflows_bwd_bytes: {len(subflows_bwd_bytes)}")

        
        
        
        
        
        
        






    # Dictionnaires pour stocker les statistiques des flux
    init_win_bytes_fwd = {}
    init_win_bytes_bwd = {}
    act_data_pkt_fwd = 0
    min_seg_size_fwd = float('inf')
    active_times = []  # Liste des temps actifs
    idle_times = []    # Liste des temps d'inactivité

    # Calcul des statistiques pour les paquets Fwd
    for pkt in fwd_packets:
        if TCP in pkt:
            # Taille de la fenêtre initiale
            win_size = pkt[TCP].window
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)
            
            # Init_Win_bytes_forward
            if key not in init_win_bytes_fwd:
                init_win_bytes_fwd[key] = []
            init_win_bytes_fwd[key].append(win_size)
            
            # Segment size minimum
            seg_size = len(pkt)
            if seg_size < min_seg_size_fwd:
                min_seg_size_fwd = seg_size
            
            # Paquets de données actifs
            if pkt[TCP].flags & 0x18:  # Check if the packet has both PSH and ACK flags (Active data)
                act_data_pkt_fwd += 1
            
            # Calcul des durées actives et inactives
            if len(active_times) > 0:
                idle_times.append(pkt.time - active_times[-1])
            active_times.append(pkt.time)

    # Calcul des statistiques pour les paquets Bwd
    for pkt in bwd_packets:
        if TCP in pkt:
            # Taille de la fenêtre initiale
            win_size = pkt[TCP].window
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)
            
            # Init_Win_bytes_backward
            if key not in init_win_bytes_bwd:
                init_win_bytes_bwd[key] = []
            init_win_bytes_bwd[key].append(win_size)

    # Calcul des statistiques pour la durée active et inactive
    active_times = np.array(active_times)
    idle_times = np.array(idle_times)

    # Active statistics
    active_mean = np.mean(active_times) if len(active_times) > 0 else 0
    active_std = np.std(active_times) if len(active_times) > 0 else 0
    active_max = np.max(active_times) if len(active_times) > 0 else 0
    active_min = np.min(active_times) if len(active_times) > 0 else 0

    # Idle statistics
    idle_mean = np.mean(idle_times) if len(idle_times) > 0 else 0
    idle_std = np.std(idle_times) if len(idle_times) > 0 else 0
    idle_max = np.max(idle_times) if len(idle_times) > 0 else 0
    idle_min = np.min(idle_times) if len(idle_times) > 0 else 0

    # Affichage des résultats
    print(f"Min Seg Size Forward: {min_seg_size_fwd}")
    print(f"Active Mean: {active_mean}")
    print(f"Active Std: {active_std}")
    print(f"Active Max: {active_max}")
    print(f"Active Min: {active_min}")
    print(f"Idle Mean: {idle_mean}")
    print(f"Idle Std: {idle_std}")
    print(f"Idle Max: {idle_max}")
    print(f"Idle Min: {idle_min}")


                

    # Convertir en DataFrame avec colonnes dans l'ordre
    data = {'Destination Port': 0,
    'Flow Duration' : [Flow_Duration],
    'Total Fwd Packets':[total_fwd_packets],
    'Total Backward Packets' :[total_bwd_packets] ,
    'Total Length of Fwd Packets':[total_length_fwd],
    'Total Length of Bwd Packets':[total_length_bwd],
    'Fwd Packet Length Max':[fwd_max],

    'Fwd Packet Length Min':[fwd_min],
    'Fwd Packet Length Mean':[fwd_mean] ,
    'Fwd Packet Length Std':[fwd_std],
    
    'Bwd Packet Length Max':[bwd_max] ,
    'Bwd Packet Length Min' :[bwd_min],
    'Bwd Packet Length Mean':[bwd_mean],
    'Bwd Packet Length Std' :[bwd_std] ,
    
    
    'Flow Bytes/s':[flow_bytes_per_sec] ,
    
    'Flow Packets/s' :[flow_packets_per_sec],
    'Flow IAT Mean':[iat_mean]  ,
    'Flow IAT Std' :[iat_std],
    'Flow IAT Max':[iat_max],
    'Flow IAT Min':[iat_min],
    'Fwd IAT Total':[fwd_iat_total],
    
    'Fwd IAT Mean':[fwd_iat_mean],
    'Fwd IAT Std' :[fwd_iat_std],
    'Fwd IAT Max':[fwd_iat_max] ,
    'Fwd IAT Min' :[fwd_iat_min],
    
    
    'Bwd IAT Total':[bwd_iat_total],
    'Bwd IAT Mean':[bwd_iat_mean] ,
    'Bwd IAT Std' :[bwd_iat_std],
    
    'Bwd IAT Max':[bwd_iat_max] ,
    'Bwd IAT Min':[bwd_iat_min], 
    
    'Fwd PSH Flags':[fwd_psh_flags] ,
    'Bwd PSH Flags':[bwd_psh_flags] ,
    'Fwd URG Flags':[fwd_urg_flags] ,
    'Bwd URG Flags':[bwd_urg_flags] ,
    'Fwd Header Length':[fwd_header_length],
    
    'Bwd Header Length':[bwd_header_length],
    
    
    'Fwd Packets/s':[fwd_packets_per_sec] ,
    'Bwd Packets/s':[bwd_packets_per_sec] ,
    
    'Min Packet Length':[min_packet_length],
    
    'Max Packet Length':[max_packet_length] ,
    'Packet Length Mean':[packet_length_mean],
    'Packet Length Std':[packet_length_std],
    
    'Packet Length Variance':[packet_length_variance], 
    
    
    
    'FIN Flag Count':[fin_flag_count], 
    'SYN Flag Count':[syn_flag_count],
    'RST Flag Count':[rst_flag_count] ,
    'PSH Flag Count':[psh_flag_count] ,
    'ACK Flag Count':[ack_flag_count] ,
    'URG Flag Count':[urg_flag_count],
    'CWE Flag Count':[cwe_flag_count] ,
    'ECE Flag Count':[ece_flag_count],
    'Down/Up Ratio':[down_up_ratio],
    
    
    'Average Packet Size':[average_packet_size],
    'Avg Fwd Segment Size':[avg_fwd_segment_size],
    'Avg Bwd Segment Size':[avg_bwd_segment_size],
    'Fwd Header Length.1':[fwd_header_length],
    
    'Fwd Avg Bytes/Bulk':[fwd_avg_bytes_bulk],
    'Fwd Avg Packets/Bulk':[fwd_avg_packets_bulk],
    'Fwd Avg Bulk Rate':[fwd_avg_bulk_rate],
    
    'Bwd Avg Bytes/Bulk' :[bwd_avg_bytes_bulk] ,
    'Bwd Avg Packets/Bulk':[bwd_avg_packets_bulk],
    'Bwd Avg Bulk Rate':[bwd_avg_bulk_rate],
    
    
    'Subflow Fwd Packets':[len(subflows_fwd_packets)],
    'Subflow Fwd Bytes' :[len(subflows_fwd_bytes)],
    'Subflow Bwd Packets':[len(subflows_bwd_packets)],
    'Subflow Bwd Bytes':[len(subflows_bwd_bytes)],
    
    
    'Init_Win_bytes_forward':[len(init_win_bytes_fwd)] ,
    'Init_Win_bytes_backward':[len(init_win_bytes_bwd)],
    'act_data_pkt_fwd':[act_data_pkt_fwd] ,
    'min_seg_size_forward' :[min_seg_size_fwd],
    'Active Mean':[active_mean],
    'Active Std':[active_std],
    'Active Max':[active_max] ,
    'Active Min':[active_min] ,
    'Idle Mean' :[idle_mean],
    'Idle Std':[idle_std] ,
    'Idle Max':[idle_max], 
    
    'Idle Min':[idle_min]}


    df = pd.DataFrame(data)

    # Afficher le DataFrame
    nombre_de_colonnes = df.shape[1]
    print(f"Nombre de colonnes : {nombre_de_colonnes}")
    #print(df)
    return df ,nb_pcks
    

 
 
 
 
import smtplib
from email.mime.text import MIMEText

 

 
 
 
 
 
 
 
 
 
 
 
 
 


def Predict(df,pcks):
    #df = df[scaler.feature_names_in_]

     # Appliquez seulement la mise à l'échelle des données
    df_scaled = scaler.transform(df)
    
    # Appliquez la transformation PCA sans recalculer les paramètres
    df_pca = pca.transform(df_scaled)
    
    # Effectuez la prédiction avec le modèle chargé
    predictions = model.predict(df_pca)
    
     
    if predictions == [1] :
        
        phone_number = '+21654993530'  # Ton numéro (avec indicatif international)
        apikey = '1703364'         # Généré ici : https://www.callmebot.com/blog/free-api-whatsapp-messages/
        message = '  ATTENTION ! ATTACKS DOSS  😈 !!!!'

        url = f'https://api.callmebot.com/whatsapp.php?phone={phone_number}&text={message}&apikey={apikey}'

        response = requests.get(url)
        print(response.text)
        
    else:
        print("the PREDICTION IS ::::",predictions)
        print("ça va bien !!")
        

         








 





 # Affiche la liste des interfaces disponibles



# Exemple de capture et extraction des caractéristiques
packets = capture_packets(interface="VMware Network Adapter VMnet8", timeout=12)  # Capture des paquets pendant 30 secondes
 
      
      
print("Capture terminée.")

# Afficher le port du premier paquet (si des paquets ont été capturés)
if packets:
    # Récupérer le premier paquet capturé
    first_packet = packets[0]
    
    # Vérifier si c'est un paquet TCP (qui contient un port)
    if first_packet.haslayer("TCP"):
        src_port = first_packet["TCP"].sport  # Port source
        dst_port = first_packet["TCP"].dport  # Port destination
        print(f"Premier paquet : Port source = {src_port}, Port destination = {dst_port}")
    else:
        print("Le premier paquet capturé n'est pas un paquet TCP.")
else:
    print("Aucun paquet capturé.")
      
      
      
      
      
      
      
      
      
      
      
      
 


print(packets)

# Extraire les caractéristiques du trafictraffic_features =
df , nb_packets =calculate_traffic_features(packets)


#print("hiiii")
print(df)
 

Predict(df, nb_packets)

 
 
 
 
 
