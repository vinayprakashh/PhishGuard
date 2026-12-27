import React, { useEffect, useRef } from 'react';
import { Animated, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { FeedItem } from '../types';

interface Props {
  item: FeedItem | null;
  onInspect: (item: FeedItem) => void;
  onDismiss: () => void;
}

export const FloatingAlertBanner: React.FC<Props> = React.memo(({ item, onInspect, onDismiss }) => {
  const anim = useRef(new Animated.Value(0)).current;

  useEffect(() => {
    if (item && item.analysis.verdict !== 'safe') {
      anim.setValue(0);
      Animated.spring(anim, {
        toValue: 1,
        useNativeDriver: true,
        tension: 70,
        friction: 10,
      }).start();
    }
  }, [item, anim]);

  if (!item || item.analysis.verdict === 'safe') return null;

  const isPhishing = item.analysis.verdict === 'phishing';

  return (
    <Animated.View
      style={[
        styles.banner,
        isPhishing ? styles.bannerDanger : styles.bannerWarn,
        {
          opacity: anim,
          transform: [
            {
              translateY: anim.interpolate({
                inputRange: [0, 1],
                outputRange: [-14, 0],
              }),
            },
          ],
        },
      ]}
    >
      <View style={styles.row}>
        <Text style={styles.pillText}>
          {isPhishing ? 'PHISHING ALERT' : 'SUSPICIOUS'} · {item.analysis.risk_score}/100
        </Text>
        <TouchableOpacity onPress={onDismiss} hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}>
          <Text style={styles.dismissText}>✕</Text>
        </TouchableOpacity>
      </View>

      <Text style={styles.senderLine} numberOfLines={1}>
        {item.channel.toUpperCase()} · {item.sender}
      </Text>
      <Text style={styles.summaryText} numberOfLines={1}>
        {item.analysis.summary}
      </Text>

      <TouchableOpacity style={styles.inspectBtn} onPress={() => onInspect(item)}>
        <Text style={styles.inspectBtnText}>Inspect Details</Text>
      </TouchableOpacity>
    </Animated.View>
  );
});

const styles = StyleSheet.create({
  banner: {
    marginHorizontal: 16,
    marginTop: 8,
    padding: 12,
    borderRadius: 12,
  },
  bannerDanger: { backgroundColor: '#991B1B' },
  bannerWarn: { backgroundColor: '#B45309' },
  row: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  pillText: { color: '#FEF2F2', fontSize: 10.5, fontWeight: '800', letterSpacing: 0.6 },
  dismissText: { color: '#FECACA', fontSize: 14, fontWeight: '700', paddingHorizontal: 4 },
  senderLine: { color: '#FFFFFF', fontSize: 13.5, fontWeight: '700', marginTop: 3 },
  summaryText: { color: '#FEE2E2', fontSize: 12, marginTop: 2 },
  inspectBtn: {
    alignSelf: 'flex-start',
    marginTop: 8,
    backgroundColor: '#FFFFFF',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 7,
  },
  inspectBtnText: { color: '#7F1D1D', fontSize: 11.5, fontWeight: '800' },
});
