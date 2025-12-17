import React, { useState, useEffect, useRef } from 'react';
import { View, Text, TextInput, TouchableOpacity, StyleSheet, Switch, Alert, AppState } from 'react-native';
import axios from 'axios';
import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';

const FRAPPE_BASE_URL = 'http://192.168.0.189:8001/';
const OAUTH_TOKEN_ENDPOINT = 'http://192.168.0.189:8001/api/method/frappe.integrations.oauth2.get_token';
const OAUTH_CLIENT_ID = 'c5vchg00q2';
const OAUTH_CLIENT_SECRET = '344e2c079e';

const BACKGROUND_TIMEOUT = 50 * 60 * 1000; // 50 minutes
let backgroundTime = null;

const refreshAccessToken = async (refreshToken) => {
  const params = new URLSearchParams();
  params.append('grant_type', 'refresh_token');
  params.append('refresh_token', refreshToken);
  params.append('client_id', OAUTH_CLIENT_ID);
  params.append('client_secret', OAUTH_CLIENT_SECRET);

  const response = await fetch(OAUTH_TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });
  const responseData = await response.json();
  if (!response.ok) {
    throw new Error(responseData.error_description || responseData.error || 'Failed to refresh token');
  }
  return responseData;
};

function LoginScreen({ navigation }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [currentScreen, setCurrentScreen] = useState('login');

  const [forgotUsernameEmail, setForgotUsernameEmail] = useState('');
  const [forgotUsernamePassword, setForgotUsernamePassword] = useState('');

  const [forgotPasswordUsername, setForgotPasswordUsername] = useState('');
  const [forgotPasswordContact, setForgotPasswordContact] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [accessToken, setAccessToken] = useState(null);
  const [refreshToken, setRefreshToken] = useState(null);
  const [tokenExpiryTime, setTokenExpiryTime] = useState(null);
  const [biometricSupported, setBiometricSupported] = useState(false);

  useEffect(() => {
    const loadTokensAndAuthenticate = async () => {
      try {
        const compatible = await LocalAuthentication.hasHardwareAsync();
        const enrolled = await LocalAuthentication.isEnrolledAsync();
        setBiometricSupported(compatible && enrolled);

        const storedAccessToken = await SecureStore.getItemAsync('accessToken');
        const storedRefreshToken = await SecureStore.getItemAsync('refreshToken');
        const storedExpiryTime = await SecureStore.getItemAsync('tokenExpiryTime');
        const storedBackgroundTime = await SecureStore.getItemAsync('backgroundTime');

        if (storedAccessToken && storedRefreshToken) {
          if (storedBackgroundTime) {
            const bgTime = parseInt(storedBackgroundTime);
            const backgroundDuration = Date.now() - bgTime;
            if (backgroundDuration >= BACKGROUND_TIMEOUT) {
              await SecureStore.deleteItemAsync('accessToken');
              await SecureStore.deleteItemAsync('refreshToken');
              await SecureStore.deleteItemAsync('tokenExpiryTime');
              await SecureStore.deleteItemAsync('backgroundTime');
              Alert.alert('Session Expired', 'App was in background too long. Please login again.');
              return;
            }
            await SecureStore.deleteItemAsync('backgroundTime');
            backgroundTime = null;
          }

          setTokenExpiryTime(storedExpiryTime ? parseInt(storedExpiryTime) : null);

          if (compatible && enrolled && storedExpiryTime) {
            const result = await LocalAuthentication.authenticateAsync({
              promptMessage: 'Authenticate to login',
              fallbackLabel: 'Use Passcode',
              disableDeviceFallback: false,
            });
            console.log('Biometric auth result:', result);
            if (result.success) {
              setAccessToken(storedAccessToken);
              setRefreshToken(storedRefreshToken);
              setTokenExpiryTime(parseInt(storedExpiryTime));
              setRememberMe(true);
              navigation.navigate('Home');
              return;
            }
          }

          const expiryTime = storedExpiryTime ? parseInt(storedExpiryTime) : null;
          const isExpired = expiryTime ? Date.now() >= expiryTime : false;

          if (isExpired) {
            try {
              const newTokens = await refreshAccessToken(storedRefreshToken);
              const newExpiry = Date.now() + (newTokens.expires_in ? newTokens.expires_in * 1000 : 3600000);

              await SecureStore.setItemAsync('accessToken', newTokens.access_token);
              if (newTokens.refresh_token) await SecureStore.setItemAsync('refreshToken', newTokens.refresh_token);
              await SecureStore.setItemAsync('tokenExpiryTime', newExpiry.toString());

              setAccessToken(newTokens.access_token);
              setRefreshToken(newTokens.refresh_token || storedRefreshToken);
              setTokenExpiryTime(newExpiry);
              setRememberMe(true);

              navigation.navigate('Home');
            } catch {
              await SecureStore.deleteItemAsync('accessToken');
              await SecureStore.deleteItemAsync('refreshToken');
              await SecureStore.deleteItemAsync('tokenExpiryTime');
              await SecureStore.deleteItemAsync('backgroundTime');
              Alert.alert('Session Expired', 'Please login again');
            }
          } else {
            setAccessToken(storedAccessToken);
            setRefreshToken(storedRefreshToken);
            setTokenExpiryTime(expiryTime);
            setRememberMe(true);

            navigation.navigate('Home');
          }
        }
      } catch {
        //
      }
    };

    loadTokensAndAuthenticate();
  }, []);

  const validateUser = async (username, password) => {
    const response = await axios.post(`${FRAPPE_BASE_URL}/api/method/library_management.api.login`, {
      usr: username,
      pwd: password,
    });
    return response.data.message.success;
  };

  const requestOAuthToken = async (username, password) => {
    const params = new URLSearchParams();
    params.append('grant_type', 'password');
    params.append('username', username);
    params.append('password', password);
    params.append('client_id', OAUTH_CLIENT_ID);
    params.append('client_secret', OAUTH_CLIENT_SECRET);

    const response = await fetch(OAUTH_TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });

    if (!response.ok) {
      const errorData = await response.json();
      throw new Error(errorData.error_description || 'Failed to obtain OAuth token');
    }

    return await response.json();
  };

  const handleLogin = async () => {
    if (!username || !password) {
      Alert.alert('Error', 'Please enter username and password');
      return;
    }
    try {
      const isValid = await validateUser(username, password);
      if (!isValid) {
        Alert.alert('Login failed', 'Invalid username or password');
        return;
      }

      const tokens = await requestOAuthToken(username, password);

      setAccessToken(tokens.access_token);
      setRefreshToken(tokens.refresh_token);
      const expiryTime = Date.now() + (tokens.expires_in ? tokens.expires_in * 1000 : 3600000);
      setTokenExpiryTime(expiryTime);

      backgroundTime = null;

      if (rememberMe) {
        await SecureStore.setItemAsync('accessToken', tokens.access_token);
        await SecureStore.setItemAsync('refreshToken', tokens.refresh_token);
        await SecureStore.setItemAsync('tokenExpiryTime', expiryTime.toString());
        await SecureStore.deleteItemAsync('backgroundTime');
      } else {
        await SecureStore.deleteItemAsync('accessToken');
        await SecureStore.deleteItemAsync('refreshToken');
        await SecureStore.deleteItemAsync('tokenExpiryTime');
        await SecureStore.deleteItemAsync('backgroundTime');
      }

      Alert.alert('Login Successful');
      navigation.navigate('Home');
    } catch (error) {
      Alert.alert('Login error', error.message || 'An error occurred');
    }
  };

  // ... forgot username/password/reset password handlers as before ...

  if (currentScreen === 'forgotUsername') {
    return (
      <View style={styles.container}>
        <View style={styles.formBox}>
          <Text style={styles.title}>Forgot Username</Text>
          <TextInput
            style={styles.input}
            placeholder="Email or Phone Number"
            value={forgotUsernameEmail}
            onChangeText={setForgotUsernameEmail}
            keyboardType="email-address"
            autoCapitalize="none"
          />
          <TextInput
            style={styles.input}
            placeholder="Password"
            value={forgotUsernamePassword}
            onChangeText={setForgotUsernamePassword}
            secureTextEntry
          />
          <TouchableOpacity style={styles.loginBtn} onPress={handleForgotUsernameSubmit}>
            <Text style={styles.btnText}>Get Username</Text>
          </TouchableOpacity>
          <TouchableOpacity onPress={() => setCurrentScreen('login')}>
            <Text style={styles.link}>Back to Login</Text>
          </TouchableOpacity>
        </View>
      </View>
    );
  }

  if (currentScreen === 'forgotPassword') {
    return (
      <View style={styles.container}>
        <View style={styles.formBox}>
          <Text style={styles.title}>Forgot Password</Text>
          <TextInput
            style={styles.input}
            placeholder="Username"
            value={forgotPasswordUsername}
            onChangeText={setForgotPasswordUsername}
            autoCapitalize="none"
          />
          <TextInput
            style={styles.input}
            placeholder="Email or Phone Number"
            value={forgotPasswordContact}
            onChangeText={setForgotPasswordContact}
            keyboardType="email-address"
          />
          <TouchableOpacity style={styles.loginBtn} onPress={handleForgotPasswordSubmit}>
            <Text style={styles.btnText}>Proceed to Reset Password</Text>
          </TouchableOpacity>
          <TouchableOpacity onPress={() => setCurrentScreen('login')}>
            <Text style={styles.link}>Back to Login</Text>
          </TouchableOpacity>
        </View>
      </View>
    );
  }

  if (currentScreen === 'resetPassword') {
    return (
      <View style={styles.container}>
        <View style={styles.formBox}>
          <Text style={styles.title}>Reset Password</Text>
          <TextInput
            style={styles.input}
            placeholder="New Password"
            value={newPassword}
            onChangeText={setNewPassword}
            secureTextEntry
          />
          <TextInput
            style={styles.input}
            placeholder="Confirm Password"
            value={confirmPassword}
            onChangeText={setConfirmPassword}
            secureTextEntry
          />
          <TouchableOpacity style={styles.loginBtn} onPress={handleResetPassword}>
            <Text style={styles.btnText}>Reset Password</Text>
          </TouchableOpacity>
          <TouchableOpacity onPress={() => setCurrentScreen('login')}>
            <Text style={styles.link}>Back to Login</Text>
          </TouchableOpacity>
        </View>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <View style={styles.formBox}>
        <Text style={styles.title}>Service Further</Text>
        <Text style={styles.loginLabel}>Login</Text>

        <TextInput
          style={styles.input}
          placeholder="Username"
          value={username}
          onChangeText={setUsername}
          autoCapitalize="none"
          placeholderTextColor="#888"
        />
        <TextInput
          style={styles.input}
          placeholder="Password"
          value={password}
          onChangeText={setPassword}
          secureTextEntry
          placeholderTextColor="#888"
        />

        <View style={styles.rememberRow}>
          <Switch value={rememberMe} onValueChange={setRememberMe} />
          <Text style={styles.rememberText}>Remember Me</Text>
        </View>

        <TouchableOpacity style={styles.loginBtn} onPress={handleLogin}>
          <Text style={styles.btnText}>Login</Text>
        </TouchableOpacity>

        <View style={styles.linksRow}>
          <TouchableOpacity onPress={() => setCurrentScreen('forgotUsername')}>
            <Text style={styles.link}>Forgot Username?</Text>
          </TouchableOpacity>
          <TouchableOpacity onPress={() => setCurrentScreen('forgotPassword')}>
            <Text style={styles.link}>Forgot Password?</Text>
          </TouchableOpacity>
        </View>
      </View>
    </View>
  );
}

function HomeScreen({ navigation }) {
  const appState = useRef(AppState.currentState);

  useEffect(() => {
    const checkAndRefreshToken = async () => {
      try {
        const storedExpiryTime = await SecureStore.getItemAsync('tokenExpiryTime');
        const storedRefreshToken = await SecureStore.getItemAsync('refreshToken');

        if (storedExpiryTime && storedRefreshToken) {
          const expiryTime = parseInt(storedExpiryTime);
          const timeUntilExpiry = expiryTime - Date.now();

          if (timeUntilExpiry < 300000 && timeUntilExpiry > 0) {
            const newTokens = await refreshAccessToken(storedRefreshToken);
            const newExpiryTime = Date.now() + (newTokens.expires_in ? newTokens.expires_in * 1000 : 3600000);
            await SecureStore.setItemAsync('accessToken', newTokens.access_token);
            if (newTokens.refresh_token) await SecureStore.setItemAsync('refreshToken', newTokens.refresh_token);
            await SecureStore.setItemAsync('tokenExpiryTime', newExpiryTime.toString());
          }
        }
      } catch (error) {
        await handleAutoLogout();
      }
    };

    const interval = setInterval(checkAndRefreshToken, 60000);
    checkAndRefreshToken();

    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const subscription = AppState.addEventListener('change', async (nextAppState) => {
      if (appState.current === 'active' && nextAppState.match(/inactive|background/)) {
        backgroundTime = Date.now();
        await SecureStore.setItemAsync('backgroundTime', backgroundTime.toString());
      }
      if (appState.current.match(/inactive|background/) && nextAppState === 'active') {
        const storedBackgroundTime = await SecureStore.getItemAsync('backgroundTime');
        if (storedBackgroundTime) {
          const bgTime = parseInt(storedBackgroundTime);
          const backgroundDuration = Date.now() - bgTime;
          if (backgroundDuration >= BACKGROUND_TIMEOUT) {
            await handleAutoLogout();
          } else {
            await SecureStore.deleteItemAsync('backgroundTime');
            backgroundTime = null;
          }
        }
      }
      appState.current = nextAppState;
    });
    return () => subscription.remove();
  }, []);

  const handleAutoLogout = async () => {
    await SecureStore.deleteItemAsync('accessToken');
    await SecureStore.deleteItemAsync('refreshToken');
    await SecureStore.deleteItemAsync('tokenExpiryTime');
    await SecureStore.deleteItemAsync('backgroundTime');
    backgroundTime = null;
    Alert.alert('Session Expired', 'App was in background for too long. Please login again.');
    navigation.navigate('Login');
  };

  const handleLogout = async () => {
    await SecureStore.deleteItemAsync('accessToken');
    await SecureStore.deleteItemAsync('refreshToken');
    await SecureStore.deleteItemAsync('tokenExpiryTime');
    await SecureStore.deleteItemAsync('backgroundTime');
    backgroundTime = null;
    Alert.alert('Logged out');
    navigation.navigate('Login');
  };

  return (
    <View style={styles.container}>
      <Text style={{ fontSize: 24, marginBottom: 20 }}>Welcome to the Home Screen!</Text>
      <TouchableOpacity style={[styles.loginBtn, { backgroundColor: '#d9534f' }]} onPress={handleLogout}>
        <Text style={styles.btnText}>Logout</Text>
      </TouchableOpacity>
    </View>
  );
}

const Stack = createNativeStackNavigator();

export default function App() {
  return (
    <NavigationContainer>
      <Stack.Navigator initialRouteName="Login">
        <Stack.Screen name="Login" component={LoginScreen} options={{ headerShown: false }} />
        <Stack.Screen name="Home" component={HomeScreen} options={{ headerShown: false }} />
      </Stack.Navigator>
    </NavigationContainer>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#FFF',
    justifyContent: 'center',
    alignItems: 'center',
    paddingHorizontal: 24,
  },
  formBox: { width: '100%', maxWidth: 400 },
  title: { fontSize: 26, fontWeight: 'bold', alignSelf: 'center', marginBottom: 30 },
  loginLabel: { fontSize: 20, marginBottom: 20, alignSelf: 'center' },
  input: {
    height: 48,
    borderColor: '#CCC',
    borderWidth: 1,
    borderRadius: 7,
    marginBottom: 18,
    paddingHorizontal: 14,
    fontSize: 16,
    backgroundColor: '#FFF',
    color: '#000',
  },
  rememberRow: { flexDirection: 'row', alignItems: 'center', marginBottom: 18 },
  rememberText: { marginLeft: 8, fontSize: 15, color: '#333' },
  loginBtn: {
    backgroundColor: '#355C9B',
    paddingVertical: 11,
    borderRadius: 6,
    marginBottom: 18,
    alignItems: 'center',
  },
  btnText: { color: '#FFF', fontWeight: 'bold', fontSize: 17 },
  linksRow: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 2 },
  link: { color: '#355C9B', fontSize: 15, textDecorationLine: 'underline', alignSelf: 'center' },
});






